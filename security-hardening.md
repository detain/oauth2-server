---
layout: default
title: Security hardening
permalink: /security-hardening/
---

# Security hardening

_This page describes the unreleased version of this fork._

[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) is the current best practice for OAuth 2.0 security. Some of it is always on in this library: redirect URIs have to match exactly (apart from the port of loopback addresses), public clients need PKCE, and refresh tokens are replaced on every use. The measures on this page are opt-in, because they can break existing clients or need support from your repositories.

~~~ php
$grant = new \League\OAuth2\Server\Grant\AuthCodeGrant(
    $authCodeRepository, // also implements AuthCodeClaimRepositoryInterface
    $refreshTokenRepository, // also implements RefreshTokenClaimRepositoryInterface
    new \DateInterval('PT10M')
);

$grant->requireCodeChallengeForAllClients();
$grant->disablePlainCodeChallengeMethod();
$grant->setIssuer('https://as.example.com');

$server->enableGrantType($grant, new \DateInterval('PT1H'));
~~~

## PKCE for all clients

`requireCodeChallengeForAllClients()` also requires a code challenge from confidential clients. Authorization requests without one are sent back with an `invalid_request` error. It takes precedence over `disableRequireCodeChallengeForPublicClients()`.

Authorization codes that were issued without a code challenge can no longer be redeemed, so a user who is logging in while you deploy this may have to start again.

## S256 only

`disablePlainCodeChallengeMethod()` stops accepting the `plain` method, which shows the code verifier in the authorization request. Clients then have to send `code_challenge_method=S256`. If they leave the parameter out, the request is rejected, because the default is `plain`.

`getCodeChallengeMethods()` returns the accepted methods. The [server metadata](/authorization-server/metadata/) uses it.

## Atomic single use

An authorization code or refresh token may only be used once. The repositories have separate methods to check whether it was revoked and to revoke it, so two requests at the same moment can both pass the check and both get tokens.

To close that gap, implement `AuthCodeClaimRepositoryInterface` and `RefreshTokenClaimRepositoryInterface` on your existing repositories. Each has one method, which marks the code or token as used and returns whether this call was the one that did it:

~~~ php
use League\OAuth2\Server\Repositories\AuthCodeClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;

class AuthCodeRepository implements AuthCodeRepositoryInterface, AuthCodeClaimRepositoryInterface
{
    public function claimAuthCode(string $codeId): bool
    {
        $statement = $this->pdo->prepare('UPDATE auth_codes SET revoked = 1 WHERE id = ? AND revoked = 0');
        $statement->execute([$codeId]);

        return $statement->rowCount() === 1;
    }

    // the methods of AuthCodeRepositoryInterface
}
~~~

~~~ php
use League\OAuth2\Server\Repositories\RefreshTokenClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;

class RefreshTokenRepository implements RefreshTokenRepositoryInterface, RefreshTokenClaimRepositoryInterface
{
    public function claimRefreshToken(string $tokenId): bool
    {
        $statement = $this->pdo->prepare('UPDATE refresh_tokens SET revoked = 1 WHERE id = ? AND revoked = 0');
        $statement->execute([$tokenId]);

        return $statement->rowCount() === 1;
    }

    // the methods of RefreshTokenRepositoryInterface
}
~~~

* It has to be a single statement, not a `SELECT` followed by an `UPDATE`, and it has to be committed right away.
* **The codes and tokens have to be in the table**, so `persistNewAuthCode()` and `persistNewRefreshToken()` have to store them. This also holds without `claimAuthCode()` and `claimRefreshToken()`: a code that is not recorded as used can be used again until it expires.
* After a claim, `isAuthCodeRevoked()` or `isRefreshTokenRevoked()` has to return `true`.
* The claim is made when the rest of the request has been validated, so an invalid request can't use up a code. If issuing the tokens fails after the claim, the client has to start again.
* If the claim returns `false`, the client gets an `invalid_grant` error.
* If you turned rotation off with `$server->revokeRefreshTokens(false)`, `claimRefreshToken()` is only called when your [refresh token policy](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token) refuses the used token. Then only one request gets a last access token.

### Device codes

The device code grant has the same gap. Implement `DeviceCodeClaimRepositoryInterface` on your device code repository:

~~~ php
use League\OAuth2\Server\Repositories\DeviceCodeClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;

class DeviceCodeRepository implements DeviceCodeRepositoryInterface, DeviceCodeClaimRepositoryInterface
{
    public function claimDeviceCode(string $codeId): bool
    {
        $statement = $this->pdo->prepare('UPDATE device_codes SET revoked = 1 WHERE id = ? AND revoked = 0');
        $statement->execute([$codeId]);

        return $statement->rowCount() === 1;
    }

    // the other methods of DeviceCodeRepositoryInterface
}
~~~

The code is claimed when the user has approved the request and the rest of it has been validated. If the claim returns `false`, the client gets an `invalid_request` error. There is no reuse event for device codes.

`persistDeviceCode()` needs care too. It is also called each time the client polls for a pending code, to store the time. The user may approve or deny the request at that moment, and the code may even be claimed. So **it must not overwrite a stored decision, and never reset `revoked`**, or a used code works again. See [Device code grant](/authorization-server/device-code-grant/#the-entity-and-the-repository) for a complete repository.

`completeDeviceAuthorizationRequest()` refuses codes that are expired, revoked or already completed by another user. The same user can still change the decision.

## Reuse events

A code or refresh token that is used twice may have been stolen. The library refuses the second use, but it does not revoke the tokens from the first one. It emits an event, so that you can:

~~~ php
use League\OAuth2\Server\RequestAuthCodeReusedEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenReusedEvent;

$revokeTokens = function (RequestAuthCodeReusedEvent|RequestRefreshTokenReusedEvent $event) use ($tokenStorage): void {
    // Your own code: revoke all access and refresh tokens of this client and user
    $tokenStorage->revokeAll($event->getClientId(), $event->getUserId());
};

$server->getEmitter()->addListener(RequestEvent::AUTH_CODE_REUSED, $revokeTokens);
$server->getEmitter()->addListener(RequestEvent::REFRESH_TOKEN_REUSED, $revokeTokens);
~~~

What a listener should do:

* Revoke the refresh tokens **and** access tokens that came from the same authorization. Revoking everything for the client and the user, as above, is the simple way. If you record [which tokens belong together](/database-setup/#tokens-that-belong-together), you can revoke only those.
* Remember that the authorization was revoked, **before** you revoke the tokens, and check that after new tokens are stored. If two requests run at the same moment, the one that won may store its tokens after your listener has run. See [Revoking an authorization](/database-setup/#revoking-an-authorization) for the statements.
* Catch the exceptions of your own code. The library does not, so the client gets the error response of your application instead of `invalid_grant`.
* Log the identifiers, not the request. `getRequest()` contains the raw token and the client secret.

`AUTH_CODE_REUSED` is only emitted if the client, the redirect URI and the code verifier are right, so someone who only has a stolen code can't use it to get the tokens of the real client revoked. `REFRESH_TOKEN_REUSED` is only emitted for the client that the token was issued to. Public clients don't authenticate, so for them anyone who has the used token can trigger it. Neither event is emitted for expired codes and tokens.

The library can't tell why a token was revoked. The event is also emitted for a refresh token that you revoked at logout, and for a client that repeats a request because it did not receive the response.

## Issuer identification

A client that uses several authorization servers can be tricked into sending a code to the wrong one. With [RFC 9207](https://tools.ietf.org/html/rfc9207) every authorization response has an `iss` parameter, which the client compares with the server it started with.

Call `setIssuer()` on each grant that uses the authorization endpoint, which are the authorization code and the implicit grant:

~~~ php
$grant->setIssuer('https://as.example.com');
~~~

`iss` is then added to successful responses and to errors that are sent to the redirect URI. Clients compare it as an exact string, so use the issuer of your [server metadata](/authorization-server/metadata/). If the two differ, creating the metadata fails with a `LogicException`.

If you create an `OAuthServerException` with a redirect URI yourself, add `iss` and `state` to that URI.

## Encryption key

Authorization codes and refresh tokens are encrypted. Use a `\Defuse\Crypto\Key` object as the encryption key and not a string:

~~~ php
$server = new \League\OAuth2\Server\AuthorizationServer(
    $clientRepository,
    $accessTokenRepository,
    $scopeRepository,
    $privateKey,
    \Defuse\Crypto\Key::loadFromAsciiSafeString($encryptionKey)
);
~~~

With a string, the real key is derived from it for every single decryption, which is slow on purpose. That takes more than 100 ms of CPU time on a typical server, also for made-up codes and refresh tokens. Anyone who knows the identifier of a public client can send those, so it is a cheap way to overload your server. With a `Key` object it takes a fraction of a millisecond.

See [Installation](/installation/#key-object) for how to generate a key. **Codes and refresh tokens that were encrypted with the string can't be read with the new key**, so after the switch users have to log in to their clients again.

Codes and refresh tokens with more than 2,097,152 characters are refused with `invalid_grant` before they are decrypted. You can set a lower limit for the size of requests in your web server.

Use [rate limiting](#rate-limiting) as well.

## Rate limiting

The library does not limit the number of requests. Do that in your application or web server, for every endpoint that the library handles:

* **Token endpoint.** It is where secrets, codes and refresh tokens can be guessed. With [DPoP](/authorization-server/dpop/), it also stores an entry for the proof of every successful request.
* **[Pushed authorization requests](/authorization-server/pushed-authorization-requests/).** Anyone who knows the identifier of a public client can store up to 64 KiB per request. Delete expired rows often.
* **[Device authorization endpoint](/authorization-server/device-code-grant/).** It stores a code for every request of a public client. Also limit how often a user code can be tried on your verification page, because user codes are short.
* **[Revocation and introspection](/authorization-server/token-revocation-and-introspection/).**

To slow down somebody who guesses secrets, count the [`client.authentication.failed`](/authorization-server/events/) events per client and per address. Don't lock a client out completely after a number of failures, or anyone who knows its identifier can do that.

## Redirects before the login

If the redirect URI is valid and something else in the authorization request is wrong, such as an unknown scope or a missing code challenge, `validateAuthorizationRequest()` throws an exception that sends the user to the redirect URI of the client.

If anyone can register a client, that makes your server an open redirector: a link to your domain, such as `/authorize?client_id=...&scope=nope`, takes the user to a site that the attacker chose, without a click. [RFC 9700, section 4.11.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.11.2) therefore requires that the user is authenticated first. The library does not know your users, so do it in one of these ways:

* Let the user log in **before** you call `validateAuthorizationRequest()`.
* Or don't send the user away if nobody is logged in, and show an error page instead:

~~~ php
try {
    $authRequest = $server->validateAuthorizationRequest($request);
} catch (\League\OAuth2\Server\Exception\OAuthServerException $exception) {
    if ($exception->hasRedirect() && !$session->isLoggedIn()) {
        // Your own code: a page that says what is wrong, without a link to the client
        return $errorPage->render($exception->getMessage(), $response);
    }

    return $exception->generateHttpResponse($response);
}
~~~

Clients that you registered yourself and trust don't need this.

## Stolen tokens and secrets

These features each have their own page:

* [DPoP](/authorization-server/dpop/) binds tokens to a key of the client, so that a stolen token is useless. Use it if public clients get refresh tokens.
* [`private_key_jwt`](/authorization-server/client-authentication/#private_key_jwt) replaces client secrets with signatures, so that there is no secret that can leak from your database or a log.
* [Pushed authorization requests](/authorization-server/pushed-authorization-requests/) keep the parameters of the authorization request out of the browser.
* [Step-up authentication](/authorization-server/step-up-authentication/) asks for a recent or stronger login before sensitive operations.
* A [refresh token policy](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token) only gives refresh tokens to those who need them.

## Client and user identifiers

A client identifier must never be equal to a user identifier. Access tokens from the client credentials grant have no user, and the resource server then reports the client identifier as `oauth_user_id`. A client that can get an identifier that is also the identifier of a user could act as that user.

Use identifiers that can't overlap, such as UUIDs or a prefix for clients, in particular if clients can choose or register their own. To refuse tokens without a user, compare `oauth_user_id` with `oauth_client_id`.

## Injecting a clock

The grants calculate and check expiry times with the system time. To use another clock, for example a fixed one in your tests, pass any [PSR-20](https://www.php-fig.org/psr/psr-20/) clock to each grant:

~~~ php
$grant->setClock($clock); // instance of \Psr\Clock\ClockInterface
~~~

Only the grants use this clock. The validators for [DPoP proofs](/authorization-server/dpop/#the-other-options) and [client assertions](/authorization-server/client-authentication/#3-set-the-validator) have an argument for one of their own. The expiry of pushed authorization requests, the `iat` and `nbf` claims of access tokens, `expires_in` in token responses, the resource server and the token server still use the system time.

## What remains up to you

* Don't enable the implicit and password grants.
* Only register redirect URIs that use `https`, a loopback address or a private scheme of a native app. The library does not check this.
* Bind access tokens to one API with [resource indicators](/authorization-server/resource-indicators/). **Check the requested resources with a listener**, in particular with [JWT profile access tokens](/authorization-server/jwt-access-tokens/), or every client can get a token for every API.
* Use one key pair per issuer. If several issuers share one, for example the tenants of an installation, their tokens are taken for each other's.
* Keep access tokens short-lived. They last one hour by default.
* Protect the consent page against CSRF, and keep each pending authorization request under a key of its own. See the [example](/authorization-server/auth-code-grant/#the-authorization-endpoint).
* Send `Content-Security-Policy: frame-ancestors 'none'` with the login, consent, device verification and error pages. Otherwise another site can show them in an invisible frame and make users click on them.
* Restrict the grants of each client with [`supportsGrantType()`](/entity-interface-client/#supportsgranttypestring-granttype-bool). By default a client may use all enabled grants.
