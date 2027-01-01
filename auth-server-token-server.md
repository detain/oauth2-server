---
layout: default
title: Token revocation and introspection
permalink: /authorization-server/token-revocation-and-introspection/
---

# Token revocation and introspection

_This page describes the unreleased version of this fork._

`TokenServer` adds two endpoints next to the authorization server:

* Revocation ([RFC 7009](https://tools.ietf.org/html/rfc7009)) lets a client revoke a token that it no longer needs, for example when the user logs out.
* Introspection ([RFC 7662](https://tools.ietf.org/html/rfc7662)) lets a resource server ask whether a token is active and what it is for.

Both accept the access tokens and refresh tokens that this library issues, including [JWT profile access tokens](/authorization-server/jwt-access-tokens/).

## Setup

~~~ php
$tokenServer = new \League\OAuth2\Server\TokenServer(
    $clientRepository, // instance of ClientRepositoryInterface
    $accessTokenRepository, // instance of AccessTokenRepositoryInterface
    $refreshTokenRepository, // instance of RefreshTokenRepositoryInterface
    'file:///path/to/public.key',
    $encryptionKey // the same Defuse\Crypto\Key object as for the authorization server
);

// Optional: use the same event listeners as the authorization server
$tokenServer->setEmitter($server->getEmitter());
~~~

Use a `Key` object and not a string as the [encryption key](/security-hardening/#encryption-key), because both endpoints try to decrypt whatever they are sent.

[Clients authenticate](/authorization-server/client-authentication/) as they do for the token endpoint. Your client repository's `validateClient()` is called with `null` as the grant type. If clients sign JWTs instead of using a secret, call `setClientAssertionValidator()` here too, with the same validator as for the authorization server.

## Revocation

~~~ php
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

$app->post('/revoke_token', function (ServerRequestInterface $request, ResponseInterface $response) use ($tokenServer) {

    try {

        return $tokenServer->respondToTokenRevocationRequest($request, $response);

    } catch (\League\OAuth2\Server\Exception\OAuthServerException $exception) {

        return $exception->generateHttpResponse($response);

    } catch (\Exception $exception) {

        // The token still exists and the client may try again
        return $response->withStatus(503)->withHeader('Retry-After', '30');

    }
});
~~~

The client sends a POST request with the `token` and its credentials. `token_type_hint` is optional. Public clients only send their `client_id`.

* Clients can only revoke their own tokens.
* Revoking a refresh token also revokes the access token that was issued with it. Revoking an access token does not revoke the refresh token.
* The response is an empty 200, also if the token is unknown, already revoked or belongs to another client. A token of another client is not revoked. RFC 7009 wants an error for it, but that would tell somebody who found a token that it is genuine.
* The validity period of an access token is ignored, so an expired token is revoked too. A resource server may have a clock that differs or tolerate some clock skew, and would still accept a token that looks expired here.
* `revokeRefreshToken()` and `revokeAccessToken()` of your repositories can be called for a token that is already revoked. They must not fail then.

If you publish [server metadata](/authorization-server/metadata/#other-endpoints), announce how clients can authenticate here.

## Introspection

~~~ php
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

$app->post('/introspect_token', function (ServerRequestInterface $request, ResponseInterface $response) use ($tokenServer) {

    try {

        return $tokenServer->respondToTokenIntrospectionRequest($request, $response);

    } catch (\League\OAuth2\Server\Exception\OAuthServerException $exception) {

        return $exception->generateHttpResponse($response);

    } catch (\Exception $exception) {

        // Do not report the token as inactive because of a failure
        return $response->withStatus(503);

    }
});
~~~

The response for an active access token looks like this:

~~~ json
{
  "active": true,
  "scope": "files:read",
  "client_id": "client-1",
  "token_type": "Bearer",
  "exp": 1798765200,
  "iat": 1798761600,
  "nbf": 1798761600,
  "sub": "user-1",
  "aud": ["https://api.example.com/v1"],
  "jti": "3f0a..."
}
~~~

**`"active": true` does not mean that the token is for the API that asks.** If you use resource indicators, the resource server has to check that `aud` contains its own identifier, and refuse the token otherwise.

`aud` has the [resources](/authorization-server/resource-indicators/) of the token. For a default access token without resources it is the client identifier. If the token has them, the response also contains `acr`, `auth_time`, `act` and `may_act`. To add members, override `getExtraParams()` of `IntrospectionResponse` and pass your class to `setResponseType()` of the handler.

**A token that is bound to a [DPoP](/authorization-server/dpop/) key has the `token_type` `DPoP` and a `cnf` member.** The resource server then has to check the proof of the request. It must not accept such a token as a Bearer token. In a custom validator, pass `cnf` to [`DPoPTokenBinding::check()`](/authorization-server/dpop/#opaque-tokens-and-custom-validators).

### Who may introspect a token

The caller has to be a confidential client. By default it only sees the tokens that were issued to it, and access tokens that are meant for it. Those have its client identifier in `aud`, or as one of their [resources](/authorization-server/resource-indicators/). Every other token is reported as `{"active": false}`. The same goes for a token that has expired or is not valid yet, without any tolerance for clock differences.

So the simplest setup for a resource server is a confidential client whose identifier is the resource that clients ask for, such as `https://api.example.com/v1`. Such a client can't use HTTP Basic, because of the colon in its identifier. It has to send its secret in the body (`client_secret_post`) or use [`private_key_jwt`](/authorization-server/client-authentication/#private_key_jwt).

**Any other resource server gets `{"active": false}` for the tokens of your clients until you allow it to see them.** The library can't tell a resource server from an ordinary client, so you have to. Override `mayIntrospect()`:

~~~ php
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;

class IntrospectionHandler extends TokenIntrospectionHandler
{
    protected function mayIntrospect(ClientEntityInterface $client, string $tokenType, array $tokenData): bool
    {
        return parent::mayIntrospect($client, $tokenType, $tokenData)
            || ($tokenType === 'access_token' && $client instanceof ClientEntity && $client->isResourceServer());
    }
}

$tokenServer->setTokenIntrospectionHandler(new IntrospectionHandler());
~~~

`isResourceServer()` is a method of your own client entity in this example.

### Repositories with side effects

Introspecting a refresh token calls `isRefreshTokenRevoked()` of your repository. If that method does more than a lookup, for example if it marks the token as used, introspection uses up the token. Move the side effect to [`claimRefreshToken()`](/refresh-token-repository-interface/), or override `isRefreshTokenRevoked()` in the handler. The revocation endpoint does not call the method.

## Opaque access tokens

If your access token entity does not return a JWT, implement `League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface` and set it on both handlers with `setBearerTokenValidator()`. Its `validateBearerToken()` method returns the claims of the token:

* `jti` and `client_id` are always needed.
* `exp` and `nbf` if the token has such limits, as a date object or a Unix timestamp. **Without `exp`, introspection reports an expired token as active.**
* `cnf` if the token is bound to a key.

It throws an `OAuthServerException` if the token is unknown or revoked, but it should accept a token that has expired or is not valid yet. Introspection checks the dates itself, and revocation can only revoke what the validator accepts. So the same validator can serve both handlers.

## What can go wrong

* Exceptions from your repositories are not caught. Turn them into a 5xx response, as above, so that a database problem does not look like an inactive token.
* `OAuthServerException` can also be a `server_error`. `generateHttpResponse()` sends it as a 500.
* **Use one key pair per issuer.** `iss` is not checked. If several issuers share a key pair, for example the tenants of an installation, the tokens of the others are reported as active too, unless your access token repository treats unknown identifiers as revoked.
* Both RFCs ask for protection against guessing. Rate limiting is up to your application.
* Parameters are only read from the request body.
* A token with more than 262,144 characters is refused with `invalid_request` and the status 413.
