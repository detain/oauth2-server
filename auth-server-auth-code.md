---
layout: default
title: Authorization code grant
permalink: /authorization-server/auth-code-grant/
---

# Authorization code grant

_This page includes changes from the unreleased version of this fork, see the [upgrade guide](/upgrade-guide/)._

The authorization code grant should be very familiar if you've ever signed into a web app using your Facebook or Google account.

## Flow

### Part One

The client will redirect the user to the authorization server with the following parameters in the query string:

* `response_type` with the value `code`
* `client_id` with the client identifier
* `redirect_uri` with the client redirect URI. This parameter is optional, but if not send the user will be redirected to a pre-registered redirect URI.
* `scope` a space delimited list of scopes
* `state` with a [CSRF](https://en.wikipedia.org/wiki/Cross-site_request_forgery) token. This parameter is optional but highly recommended. You should store the value of the CSRF token in the user's session to be validated when they return.
* `code_challenge` with the [PKCE](https://tools.ietf.org/html/rfc7636) code challenge. This parameter is required for public clients, and for all clients if you call [`requireCodeChallengeForAllClients()`](/security-hardening/)
* `code_challenge_method` with the value `S256`. If this parameter is not sent, `plain` is used.
* `resource` with the URI of the API that the token is for. This parameter is optional, see [Resource indicators](/authorization-server/resource-indicators/).
* `acr_values` and `max_age` to ask for a certain or a recent login. They are optional and have to be enabled, see [Step-up authentication](/authorization-server/step-up-authentication/).
* `dpop_jkt` to bind the code to a key of the client. It is optional and has to be enabled, see [DPoP](/authorization-server/dpop/).

The client can also send these parameters to the authorization server directly and only put a reference in the URL, see [Pushed authorization requests](/authorization-server/pushed-authorization-requests/).

All of these parameters will be validated by the authorization server.

The user will then be asked to login to the authorization server and approve the client.

If the user approves the client they will be redirected from the authorization server to the client's redirect URI with the following parameters in the query string:

* `code` with the authorization code
* `state` with the state parameter sent in the original request. You should compare this value with the value stored in the user's session to ensure the authorization code obtained is in response to requests made by this client rather than another client application.
* `iss` with the issuer identifier of the authorization server, if you set one with [`setIssuer()`](/security-hardening/#issuer-identification)

If the user denies the request, or if the scope, the code challenge or the resource is not valid, the user is redirected with an `error` parameter instead. If the client or the redirect URI is not valid, the user is not redirected.

### Part Two

The client will now send a POST request to the authorization server with the following parameters:

* `grant_type` with the value of `authorization_code`
* `client_id` with the client identifier
* `client_secret` with the client secret, unless the client uses [another way to authenticate](/authorization-server/client-authentication/)
* `redirect_uri` must be identical to the `redirect_uri` parameter included in Part One. If no `redirect_uri` parameter was included in Part One, this parameter should be omitted.
* `code` with the authorization code from the query string
* `code_verifier` with the PKCE code verifier, if a `code_challenge` was sent in Part One
* `resource` to limit the access token to some of the resources from Part One. This parameter is optional.
 
Note that you need to decode the `code` query string first. You can do that with `urldecode($code)`.

The authorization server will respond with a JSON object containing the following properties:

* `token_type` with the value `Bearer`, or `DPoP` if the token is bound to a [key of the client](/authorization-server/dpop/)
* `expires_in` with an integer representing the TTL of the access token
* `access_token` a JWT signed with the authorization server's private key
* `scope` a space-delimited list of the scopes of the access token. It can differ from the requested scopes, and is left out if the token has none
* `refresh_token` an encrypted payload that can be used to refresh the access token when it expires. [You can decide](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token) whether the client gets one.

An authorization code can only be used once. To enforce that for requests at the same moment too, and to react when a code is used again, see [Security hardening](/security-hardening/#atomic-single-use).

### Redirect URIs

The `redirect_uri` has to be identical to one that is registered for the client. The only exception is for native apps: `http://127.0.0.1` and `http://[::1]` may use any port. `http://localhost` has to match exactly, including the port.

## Setup

Wherever you initialize your objects, initialize a new instance of the authorization server and bind the storage interfaces and authorization code grant:

~~~ php
// Init our repositories
$clientRepository = new ClientRepository(); // instance of ClientRepositoryInterface
$scopeRepository = new ScopeRepository(); // instance of ScopeRepositoryInterface
$accessTokenRepository = new AccessTokenRepository(); // instance of AccessTokenRepositoryInterface
$authCodeRepository = new AuthCodeRepository(); // instance of AuthCodeRepositoryInterface
$refreshTokenRepository = new RefreshTokenRepository(); // instance of RefreshTokenRepositoryInterface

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

$grant = new \League\OAuth2\Server\Grant\AuthCodeGrant(
     $authCodeRepository,
     $refreshTokenRepository,
     new \DateInterval('PT10M') // authorization codes will expire after 10 minutes
 );

$grant->setRefreshTokenTTL(new \DateInterval('P1M')); // refresh tokens will expire after 1 month

// Enable the authentication code grant on the server
$server->enableGrantType(
    $grant,
    new \DateInterval('PT1H') // access tokens will expire after 1 hour
);
~~~

## Implementation

_Please note: These examples here demonstrate usage with the Slim Framework; Slim is not a requirement to use this library, you just need something that generates PSR7-compatible HTTP requests and responses._

The client will redirect the user to an authorization endpoint.

~~~ php
$app->get('/authorize', function (ServerRequestInterface $request, ResponseInterface $response) use ($server) {
   
    try {
    
        // Validate the HTTP request and return an AuthorizationRequest object.
        $authRequest = $server->validateAuthorizationRequest($request);
        
        // The auth request object can be serialized and saved into a user's session.
        // You will probably want to redirect the user at this point to a login endpoint.
        
        // Once the user has logged in set the user on the AuthorizationRequest
        $authRequest->setUser(new UserEntity()); // an instance of UserEntityInterface
        
        // At this point you should redirect the user to an authorization page.
        // This form will ask the user to approve the client and the scopes requested.
        
        // Once the user has approved or denied the client update the status
        // (true = approved, false = denied)
        $authRequest->setAuthorizationApproved(true);
        
        // Return the HTTP redirect response
        return $server->completeAuthorizationRequest($authRequest, $response);
        
    } catch (OAuthServerException $exception) {
    
        // All instances of OAuthServerException can be formatted into a HTTP response
        return $exception->generateHttpResponse($response);
        
    } catch (\Exception $exception) {
    
        // Unknown exception
        $body = new Stream(fopen('php://temp', 'r+'));
        $body->write($exception->getMessage());
        return $response->withStatus(500)->withBody($body);
        
    }
});
~~~

The client will request an access token using an authorization code so create an `/access_token` endpoint.

~~~ php
$app->post('/access_token', function (ServerRequestInterface $request, ResponseInterface $response) use ($server) {

    try {
    
        // Try to respond to the request
        return $server->respondToAccessTokenRequest($request, $response);

    } catch (\League\OAuth2\Server\Exception\OAuthServerException $exception) {
    
        // All instances of OAuthServerException can be formatted into a HTTP response
        return $exception->generateHttpResponse($response);
        
    } catch (\Exception $exception) {
    
        // Unknown exception
        $body = new Stream(fopen('php://temp', 'r+'));
        $body->write($exception->getMessage());
        return $response->withStatus(500)->withBody($body);
    }
});
~~~

