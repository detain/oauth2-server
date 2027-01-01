---
layout: default
title: Resource owner password credentials grant
permalink: /authorization-server/resource-owner-password-credentials-grant/
---

# Resource owner password credentials grant

The password grant is no longer recommended for use because it forces a user to share their password with a client 
application. You should use the authorization grant in place of this grant. 

Details of this grant are left here for legacy implementation purposes. 

## Flow

The client will ask the user for their authorization credentials (usually a username and password).

The client then sends a POST request with following body parameters to the authorization server:

* `grant_type` with the value `password`
* `client_id` with the the client's ID
* `client_secret` with the client's secret
* `scope` with a space-delimited list of requested scope permissions.
* `username` with the user's username
* `password` with the user's password

The authorization server will respond with a JSON object containing the following properties:

* `token_type` with the value `Bearer`
* `expires_in` with an integer representing the TTL of the access token
* `access_token` a JWT signed with the authorization server's private key
* `scope` a space-delimited list of the scopes of the access token. It can differ from the requested scopes, and is left out if the token has none (unreleased version)
* `refresh_token` an encrypted payload that can be used to refresh the access token when it expires.

## Setup

Wherever you initialize your objects, initialize a new instance of the authorization server and bind the storage interfaces and authorization code grant:

~~~ php
// Init our repositories
$clientRepository = new ClientRepository(); // instance of ClientRepositoryInterface
$scopeRepository = new ScopeRepository(); // instance of ScopeRepositoryInterface
$accessTokenRepository = new AccessTokenRepository(); // instance of AccessTokenRepositoryInterface
$userRepository = new UserRepository(); // instance of UserRepositoryInterface
$refreshTokenRepository = new RefreshTokenRepository(); // instance of RefreshTokenRepositoryInterface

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

$grant = new \League\OAuth2\Server\Grant\PasswordGrant(
     $userRepository,
     $refreshTokenRepository
);

$grant->setRefreshTokenTTL(new \DateInterval('P1M')); // refresh tokens will expire after 1 month

// Enable the password grant on the server
$server->enableGrantType(
    $grant,
    new \DateInterval('PT1H') // access tokens will expire after 1 hour
);
~~~

To let clients use the refresh tokens, also enable the [refresh token grant](/authorization-server/refresh-token-grant/#setup) on the same server. Without it, they get refresh tokens that they can't use.

## Implementation

_Please note: These examples here demonstrate usage with the Slim Framework; Slim is not a requirement to use this library, you just need something that generates PSR7-compatible HTTP requests and responses._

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
