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
* The codes and tokens have to be in the table, so `persistNewAuthCode()` and `persistNewRefreshToken()` have to store them.
* After a claim, `isAuthCodeRevoked()` or `isRefreshTokenRevoked()` has to return `true`.
* The claim is made when the rest of the request has been validated, so an invalid request can't use up a code. If issuing the tokens fails after the claim, the client has to start again.
* If the claim returns `false`, the client gets an `invalid_grant` error.
* `claimRefreshToken()` is not called if you turned rotation off with `$server->revokeRefreshTokens(false)`.

### Device codes

The device code grant has the same gap. Implement `DeviceCodeClaimRepositoryInterface` on your device code repository:

~~~ php
use League\OAuth2\Server\Entities\DeviceCodeEntityInterface;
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

`persistDeviceCode()` needs care too. It is also called each time the client polls for a pending code, to store the time. The user may approve or deny the request at that moment, so **a poll must not overwrite a stored decision**. When you update an existing code and `getUserIdentifier()` of the entity is `null`, only store the value of `getLastPolledAt()`.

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

* Revoke the refresh tokens **and** access tokens that came from the same authorization. Revoking everything for the client and the user, as above, is the simple way. If you record which tokens belong together, you can revoke only those: the events have `getAuthCodeId()`, or `getRefreshTokenId()` and `getAccessTokenId()`, and `finalizeScopes()` of the scope repository receives the identifier of the authorization code.
* Remember that the authorization was revoked, and check that when new tokens are stored. If two requests run at the same moment, the one that won may store its tokens after your listener has run.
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

Limit the number of requests to the token, revocation and introspection endpoints as well. The library does not do that.

## Client and user identifiers

A client identifier must never be equal to a user identifier. Access tokens from the client credentials grant have no user, and the resource server then reports the client identifier as `oauth_user_id`. A client that can get an identifier that is also the identifier of a user could act as that user.

Use identifiers that can't overlap, such as UUIDs or a prefix for clients, in particular if clients can choose or register their own. To refuse tokens without a user, compare `oauth_user_id` with `oauth_client_id`.

## Injecting a clock

The grants calculate and check expiry times with the system time. To use another clock, for example a fixed one in your tests, pass any [PSR-20](https://www.php-fig.org/psr/psr-20/) clock to each grant:

~~~ php
$grant->setClock($clock); // instance of \Psr\Clock\ClockInterface
~~~

Only the grants use this clock. The `iat` and `nbf` claims of access tokens, `expires_in` in token responses, the resource server and the token server still use the system time.

## What remains up to you

* Don't enable the implicit and password grants.
* Only register redirect URIs that use `https`, a loopback address or a private scheme of a native app. The library does not check this.
* Bind access tokens to one API with [resource indicators](/authorization-server/resource-indicators/).
* Keep access tokens short-lived. They last one hour by default.
* Protect the login and consent pages against clickjacking.
