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
    'file://path/to/public.key',
    $encryptionKey // the encryption key of the authorization server
);

// Optional: use the same event listeners as the authorization server
$tokenServer->setEmitter($server->getEmitter());
~~~

Clients authenticate as they do for the token endpoint. Your client repository's `validateClient()` is called with `null` as the grant type.

## Revocation

~~~ php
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
* The response is an empty 200, also if the token is unknown, expired, already revoked or belongs to another client.
* `revokeRefreshToken()` and `revokeAccessToken()` of your repositories can be called for a token that is already revoked. They must not fail then.

## Introspection

~~~ php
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

`aud` has the [resources](/authorization-server/resource-indicators/) of the token. For a default access token without resources it is the client identifier. To add members, override `getExtraParams()` of `IntrospectionResponse` and pass your class to `setResponseType()` of the handler.

### Who may introspect a token

The caller has to be a confidential client. By default it only sees the tokens that were issued to it, and access tokens that name it in `aud`. Every other token is reported as `{"active": false}`.

**This means that a resource server gets `{"active": false}` for the tokens of your clients until you allow it to see them.** The library can't tell a resource server from an ordinary client, so you have to. Override `mayIntrospect()`:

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

If your access token entity does not return a JWT, implement `League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface` and set it on both handlers with `setBearerTokenValidator()`. Its `validateBearerToken()` method returns the claims of the token, at least `jti` and `client_id`. It throws an `OAuthServerException` if the token is not valid.

## What can go wrong

* Exceptions from your repositories are not caught. Turn them into a 5xx response, as above, so that a database problem does not look like an inactive token.
* `OAuthServerException` can also be a `server_error`. `generateHttpResponse()` sends it as a 500.
* Both RFCs ask for protection against guessing. Rate limiting is up to your application.
* Parameters are only read from the request body.
