---
layout: default
title: Refresh token grant
permalink: /authorization-server/refresh-token-grant/
---

# Refresh token grant

_This page includes changes from the unreleased version of this fork, see the [upgrade guide](/upgrade-guide/)._

Access tokens eventually expire; however some grants respond with a refresh token which enables the client to refresh the access token.

## Flow

The client sends a POST request with following body parameters to the authorization server:

* `grant_type` with the value `refresh_token`
* `refresh_token` with the refresh token
* `client_id` with the the client's ID
* `client_secret` with the client's secret
* `scope` with a space-delimited list of requested scope permissions. This is optional; if not sent the original scopes will be used, otherwise you can request a reduced set of scopes.
* `resource` to limit the new access token to some of the granted [resources](/authorization-server/resource-indicators/). This is optional; if not sent the access token is bound to all granted resources.

The authorization server will respond with a JSON object containing the following properties:

* `token_type` with the value `Bearer`
* `expires_in` with an integer representing the TTL of the access token
* `access_token` a new JWT signed with the authorization server's private key
* `scope` a space-delimited list of the scopes of the access token. It can differ from the requested scopes, and is left out if the token has none
* `refresh_token` an encrypted payload that can be used to refresh the access token when it expires

### Scopes

Requesting fewer scopes only affects the new access token. The new refresh token keeps the original scopes, so the client can request them again later. Requesting a scope that was not part of the original ones is refused with `invalid_scope`.

### Reuse of refresh tokens

The old refresh token and its access token are revoked when the client gets new ones. A refresh token that is used again is refused with `invalid_grant`. See [Security hardening](/security-hardening/#atomic-single-use) for how to enforce this for requests at the same moment too, and how to react when a used token is presented again.

You can turn this off with `$server->revokeRefreshTokens(false)`, before you enable the grants. The old refresh token then remains valid, which is not recommended.

## Setup

Wherever you initialize your objects, initialize a new instance of the authorization server and bind the storage interfaces and authorization code grant:

~~~ php
// Init our repositories
$clientRepository = new ClientRepository();
$accessTokenRepository = new AccessTokenRepository();
$scopeRepository = new ScopeRepository();
$refreshTokenRepository = new RefreshTokenRepository();

// Path to public and private keys
$privateKey = 'file://path/to/private.key';
//$privateKey = new CryptKey('file://path/to/private.key', 'passphrase'); // if private key has a pass phrase
$encryptionKey = \Defuse\Crypto\Key::loadFromAsciiSafeString(getenv('OAUTH_ENCRYPTION_KEY')); // generate using vendor/bin/generate-defuse-key

// Setup the authorization server
$server = new \League\OAuth2\Server\AuthorizationServer(
    $clientRepository,
    $accessTokenRepository,
    $scopeRepository,
    $privateKey,
    $encryptionKey
);

$grant = new \League\OAuth2\Server\Grant\RefreshTokenGrant($refreshTokenRepository);
$grant->setRefreshTokenTTL(new \DateInterval('P1M')); // new refresh tokens will expire after 1 month

// Enable the refresh token grant on the server
$server->enableGrantType(
    $grant,
    new \DateInterval('PT1H') // new access tokens will expire after an hour
);
~~~

## Implementation

The client will request an access token so create an `/access_token` endpoint.

~~~ php
$app->post('/access_token', function (ServerRequestInterface $request, ResponseInterface $response) use ($app) {

    /* @var \League\OAuth2\Server\AuthorizationServer $server */
    $server = $app->getContainer()->get(AuthorizationServer::class);

    // Try to respond to the request
    try {
        return $server->respondToAccessTokenRequest($request, $response);

    } catch (\League\OAuth2\Server\Exception\OAuthServerException $exception) {
        return $exception->generateHttpResponse($response);

    } catch (\Exception $exception) {
        $body = new Stream('php://temp', 'r+');
        $body->write($exception->getMessage());
        return $response->withStatus(500)->withBody($body);
    }
});
~~~
