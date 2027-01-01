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

* `token_type` with the value `Bearer`, or `DPoP` if the token is bound to a [key of the client](/authorization-server/dpop/)
* `expires_in` with an integer representing the TTL of the access token
* `access_token` a new JWT signed with the authorization server's private key
* `scope` a space-delimited list of the scopes of the access token. It can differ from the requested scopes, and is left out if the token has none
* `refresh_token` an encrypted payload that can be used to refresh the access token when it expires. It is left out if [your policy](#who-gets-a-refresh-token) says no

### Scopes

Requesting fewer scopes only affects the new access token. The new refresh token keeps the original scopes, so the client can request them again later. Requesting a scope that was not part of the original ones is refused with `invalid_scope`.

### Reuse of refresh tokens

The old refresh token and its access token are revoked when the client gets new ones. A refresh token that is used again is refused with `invalid_grant`. See [Security hardening](/security-hardening/#atomic-single-use) for how to enforce this for requests at the same moment too, and how to react when a used token is presented again.

You can turn this off with `$server->revokeRefreshTokens(false)`, before you enable the grants. The old refresh token then remains valid, which is not recommended.

### Who gets a refresh token

By default every client that may use the `refresh_token` grant gets a refresh token. To decide that per token, implement `RefreshTokenPolicyInterface` on your refresh token repository. This one only issues a refresh token if the user approved the scope `offline_access`:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Repositories\RefreshTokenPolicyInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;

class RefreshTokenRepository implements RefreshTokenRepositoryInterface, RefreshTokenPolicyInterface
{
    public function shouldIssueRefreshToken(
        AccessTokenEntityInterface $accessToken,
        array $scopeIdentifiers,
        string $grantType
    ): bool {
        return in_array('offline_access', $scopeIdentifiers, true);
    }

    // the methods of RefreshTokenRepositoryInterface
}
~~~

* Your scope repository has to know `offline_access`, like any other scope.
* Decide by `$scopeIdentifiers`, the scopes that the refresh token would have. The access token may have fewer.
* The client and the user are available with `$accessToken->getClient()` and `$accessToken->getUserIdentifier()`.
* `$grantType` is the grant of the current request, so `refresh_token` on a refresh.
* The method can only say no. It is not called for clients that may not use the `refresh_token` grant.
* If it returns `false` on a refresh, the client gets a last access token and the session ends.
* With `revokeRefreshTokens(false)` the used refresh token stays valid, so the method also decides about that one, by its own scopes. It is revoked if the answer is `false`. Other refresh tokens of the same session are not known to the grant. Each of them gives one more access token before it is revoked too. To end such a session at once, revoke all of its refresh tokens in your repository.

The policy works for all grants that issue refresh tokens. The repository that you pass to each grant has to implement it.

## Setup

Wherever you initialize your objects, initialize a new instance of the authorization server and bind the storage interfaces and authorization code grant:

~~~ php
// Init our repositories
$clientRepository = new ClientRepository();
$accessTokenRepository = new AccessTokenRepository();
$scopeRepository = new ScopeRepository();
$refreshTokenRepository = new RefreshTokenRepository();

// Path to public and private keys
$privateKey = 'file:///path/to/private.key';
//$privateKey = new \League\OAuth2\Server\CryptKey('file:///path/to/private.key', 'passphrase'); // if private key has a pass phrase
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
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

$app->post('/access_token', function (ServerRequestInterface $request, ResponseInterface $response) use ($server) {

    try {

        // Try to respond to the request
        return $server->respondToAccessTokenRequest($request, $response);

    } catch (OAuthServerException $exception) {

        // All instances of OAuthServerException can be formatted into a HTTP response
        return $exception->generateHttpResponse($response);

    } catch (\Throwable $exception) {

        // Don't send the message to the client. It can contain details of your database or configuration
        error_log((string) $exception);

        return $response->withStatus(500);

    }
});
~~~
