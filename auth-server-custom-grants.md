---
layout: default
title: Authorization server custom grants
permalink: /authorization-server/custom-grants/
---

# Authorization server custom grants

_This page describes the unreleased version of this fork._

If none of the grants fits, you can write your own. Check first whether you need to:

* To exchange one token for another, use the [token exchange grant](/authorization-server/token-exchange-grant/). It can also accept tokens of other issuers.
* To add a login with an external provider, offer it on the login page of the authorization code grant. Your clients then need no changes.

## Example

This grant lets a mobile app exchange a token of an external identity provider for an access token. Extend `AbstractGrant`, which has the code for client authentication, scopes, resources and DPoP:

~~~ php
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\RequestAccessTokenEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use Psr\Http\Message\ServerRequestInterface;

class ExternalLoginGrant extends AbstractGrant
{
    public function __construct(private ExternalTokenVerifier $verifier)
    {
    }

    public function getIdentifier(): string
    {
        return 'urn:example:oauth:grant-type:external-login';
    }

    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        \DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        // Authenticate the client, and check that it may use this grant
        $client = $this->validateClient($request);

        $scopes = $this->validateScopes($this->getRequestParameter('scope', $request, $this->defaultScope));

        $externalToken = $this->getRequestParameter('external_token', $request)
            ?? throw OAuthServerException::invalidRequest('external_token');

        // Your own code: returns the identifier of the user in your system, or null
        $userId = $this->verifier->getUserIdentifier($externalToken);

        if ($userId === null) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::USER_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidGrant('The external token is not valid');
        }

        $scopes = $this->scopeRepository->finalizeScopes($scopes, $this->getIdentifier(), $client, $userId);

        // The `resource` parameter
        $resources = $this->resolveResources(
            $request,
            $client,
            $userId,
            $scopes,
            $this->getRequestedResources($request)
        );

        // Find out whether the token can be issued. The second check has to be the last one, it uses up the DPoP proof
        $newToken = $this->createCheckedAccessToken($accessTokenTTL, $client, $userId, $scopes, $resources);
        $this->assertTokenCanBeIssued($client, $scopes, $userId);

        // If the grant uses something up, such as a code of its own, do it here

        $accessToken = $this->issueNewAccessToken($newToken, $accessTokenTTL, $client, $userId, $scopes, $resources);
        $this->getEmitter()->emit(new RequestAccessTokenEvent(RequestEvent::ACCESS_TOKEN_ISSUED, $request, $accessToken));

        $responseType->setAccessToken($accessToken);

        return $responseType;
    }
}
~~~

Enable it like any other grant:

~~~ php
$server->enableGrantType(new ExternalLoginGrant($externalTokenVerifier), new \DateInterval('PT1H'));
~~~

The client sends a POST request to the token endpoint, with the identifier of the grant as `grant_type`.

## The identity of the user

**Never log a user in with something that the client merely claims**, such as a user identifier, an email address or a social media profile. Anyone can send the identifier of somebody else.

An external token has to be verified too. The verifier in the example has to:

* check the signature of the token, or ask the provider about it,
* check the issuer and the expiry time,
* **check that the token was issued for your application** (`aud` of an ID token, or the application identifier that the provider reports). Otherwise any other application that the user ever logged in to can use its token to get into the account here,
* look up the user by the issuer and the subject of the token, not by the email address.

## Checklist

* **Identifier.** Use an absolute URI of your own, such as `urn:example:oauth:grant-type:external-login`. RFC 6749 section 4.5 requires that for additional grants.
* **Which clients may use it.** If your client entity has a `supportsGrantType(string $grantType): bool` method, `validateClient()` refuses other clients with `unauthorized_client`. Without that method, every client can use the new grant.
* **Public clients.** `validateClient()` lets them pass with only a `client_id`. Check `$client->isConfidential()` if that is not enough.
* **Order.** Validate everything before you use up a code or revoke a token, as in the example. `createCheckedAccessToken()` finds out whether the token can be issued at all. `assertTokenCanBeIssued()` comes after it, because it uses up the [DPoP](/authorization-server/dpop/#custom-grants-and-responses) proof.
* **Scopes.** Both calls are needed. `validateScopes()` checks the syntax and that the scopes exist, `finalizeScopes()` is where your scope repository decides whether this client and user may have them.
* **Resources.** If you call `issueAccessToken()` and leave the resources out, the `resource` parameter is ignored and the client gets a token that works everywhere. If the grant issues refresh tokens, also call `setGrantedResources($responseType, $resources)`, or the restriction is lost on refresh.
* **State.** Every token request runs on a copy of the grant, so that requests in one process can't mix. What you store in a property during a request is gone afterwards.
* **Refresh tokens.** Call `setRefreshTokenRepository()` in the constructor, and then `issueRefreshToken($accessToken)`. If the refresh token should have other scopes than the access token, call `issueRefreshTokenWithScopes($accessToken, $scopeIdentifiers)` instead. Both return `null` if the client may not have one. Otherwise emit `RequestRefreshTokenEvent` with the name `RequestEvent::REFRESH_TOKEN_ISSUED`, and call `$responseType->setRefreshToken()`.
* **Authorization endpoint.** Extend `AbstractAuthorizeGrant` if the grant needs it, and implement [`AuthorizationEndpointMetadataInterface`](/authorization-server/metadata/#what-is-derived-from-the-server).

## Subclasses of the existing grants

If you extend `AuthCodeGrant`, `ImplicitGrant` or `AbstractAuthorizeGrant` and override `completeAuthorizationRequest()`, your method has to keep three things of the request. If it loses one, a `LogicException` is thrown, so that no token can do more than the user approved:

~~~ php
// The payload of your own authorization code
$payload = [
    // ... client_id, auth_code_id and the others
    'resources' => $this->getAuthorizedResources($authorizationRequest),
    ...$this->getVerifiedAuthenticationContext($authorizationRequest)?->toPayload() ?? [],
    ...$this->getAuthCodeBinding($authorizationRequest),
];
~~~

These are the [resources](/authorization-server/resource-indicators/), the [authentication of the user](/authorization-server/step-up-authentication/) and the [DPoP](/authorization-server/dpop/) key. If you issue an access token right away, as the implicit grant does, call `issueResourceRestrictedAccessToken()` with the resources, inside of `issueWithAuthenticationContext()`. There is no DPoP in that case.

The library recognizes its authorization codes by `auth_code_id` in the payload. **If your code has another format, nothing is checked**, so test it. `AuthorizationServer` tells the grant which request it completes, with `withAuthorizationRequest()`. If you call `completeAuthorizationRequest()` of a grant yourself, call it on the copy that `withAuthorizationRequest($authorizationRequest)` returns. Otherwise nothing is checked either.

A subclass of `BearerTokenResponse` that builds its own refresh token payload has to add these. The `LogicException` only comes when the response is created, after the old tokens of a client were revoked, so test it before you deploy:

* `getRefreshTokenResources()` as `resources`, unless the list is empty
* `...$this->getRefreshTokenAuthenticationContext()`
* `...$this->getRefreshTokenMayAct()`, if you use the [`may_act` claim](/authorization-server/token-exchange-grant/#delegation-and-impersonation)
* `...$this->getRefreshTokenBinding()`

If you implement `GrantTypeInterface` without `AbstractGrant`, you have to do all of this yourself, including [client assertions](/authorization-server/client-authentication/#private_key_jwt).
