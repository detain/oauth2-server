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

To let clients use the refresh tokens, also enable the [refresh token grant](/authorization-server/refresh-token-grant/#setup) on the same server. Without it, they get refresh tokens that they can't use.

## Implementation

_Please note: These examples here demonstrate usage with the Slim Framework; Slim is not a requirement to use this library, you just need something that generates PSR7-compatible HTTP requests and responses._

### The authorization endpoint

The client will redirect the user to an authorization endpoint. It validates the request, the user logs in and decides on a consent page, and the user is sent back to the client. This is a complete example, which you can also use for the implicit grant.

The pending request is kept in the session. Start it with these settings. `Lax` is needed because the user comes from the site of the client:

~~~ php
session_start([
    'cookie_secure' => true,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
    'use_strict_mode' => true,
]);
~~~

~~~ php
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

$app->get('/authorize', function (ServerRequestInterface $request, ResponseInterface $response) use ($server) {
    try {
        // Validate the HTTP request and return an AuthorizationRequest object
        $authRequest = $server->validateAuthorizationRequest($request);
    } catch (OAuthServerException $exception) {
        // All instances of OAuthServerException can be formatted into a HTTP response
        return $exception->generateHttpResponse($response);
    }

    // The user can have several tabs open, so each request gets a random key of its own. Keep the last 10
    $key = bin2hex(random_bytes(16));
    $_SESSION['authorizations'] = array_slice(
        [$key => $authRequest] + ($_SESSION['authorizations'] ?? []),
        0,
        10,
        true
    );

    return $response->withStatus(303)->withHeader('Location', '/consent?key=' . $key);
});
~~~

The consent page names the client and the scopes. The form is sent with POST, and has the key of the request and a token against [CSRF](https://en.wikipedia.org/wiki/Cross-site_request_forgery):

~~~ php
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

$app->get('/consent', function (ServerRequestInterface $request, ResponseInterface $response) {
    $key = $request->getQueryParams()['key'] ?? null;
    $authRequest = is_string($key) ? $_SESSION['authorizations'][$key] ?? null : null;

    // No other site may show this page in a frame
    $response = $response->withHeader('Content-Security-Policy', "frame-ancestors 'none'");

    if ($authRequest === null) {
        $response->getBody()->write('This request has expired. Please go back to the application and try again.');

        return $response->withStatus(400);
    }

    if (!isset($_SESSION['user_id'])) {
        return $response->withStatus(303)->withHeader('Location', '/login?key=' . $key);
    }

    $_SESSION['csrf_token'] ??= bin2hex(random_bytes(32));

    $client = htmlspecialchars($authRequest->getClient()->getName());
    $scopes = htmlspecialchars(implode(', ', array_map(
        static fn ($scope) => $scope->getIdentifier(),
        $authRequest->getScopes()
    )));

    $response->getBody()->write(<<<HTML
        <p>{$client} asks for access to your account: {$scopes}</p>
        <form method="post" action="/consent">
            <input type="hidden" name="key" value="{$key}">
            <input type="hidden" name="csrf_token" value="{$_SESSION['csrf_token']}">
            <button name="decision" value="approve">Allow</button>
            <button name="decision" value="deny">Deny</button>
        </form>
        HTML);

    return $response;
});

$app->post('/consent', function (ServerRequestInterface $request, ResponseInterface $response) use ($server) {
    $form = (array) $request->getParsedBody();
    $key = $form['key'] ?? null;
    $token = $form['csrf_token'] ?? null;
    $authRequest = is_string($key) ? $_SESSION['authorizations'][$key] ?? null : null;

    if (
        $authRequest === null
        || !isset($_SESSION['user_id'], $_SESSION['csrf_token'])
        || !is_string($token)
        || !hash_equals($_SESSION['csrf_token'], $token)
    ) {
        $response->getBody()->write('This request has expired. Please go back to the application and try again.');

        return $response->withStatus(400);
    }

    unset($_SESSION['authorizations'][$key]);

    $user = new UserEntity(); // your class, it implements UserEntityInterface and uses EntityTrait
    $user->setIdentifier($_SESSION['user_id']);

    $authRequest->setUser($user);
    $authRequest->setAuthorizationApproved(($form['decision'] ?? null) === 'approve');

    try {
        // Redirect the user back to the client
        return $server->completeAuthorizationRequest($authRequest, $response);
    } catch (OAuthServerException $exception) {
        // Also if the user denied the request
        return $exception->generateHttpResponse($response);
    }
});
~~~

The login page is your own code. When the password has been checked, give the session a new identifier and go back to the consent page:

~~~ php
session_regenerate_id(true);
unset($_SESSION['csrf_token']);
$_SESSION['user_id'] = $userId; // a string

return $response->withStatus(303)->withHeader('Location', '/consent?key=' . rawurlencode($key));
~~~

* **Don't keep only one pending request in the session.** A link or popup of an attacker could replace it while the consent page is open, and the user would approve another client than the one on the page.
* **Never approve in a GET request**, and always check the token of the form. Otherwise another site can approve in the name of the user. Protect the login form against CSRF too.
* Send the `Content-Security-Policy` header with the login page and your error pages as well.
* On logout, destroy the session. The pending requests belong to it.
* If anyone can register a client, read [Redirects before the login](/security-hardening/#redirects-before-the-login) too.
* Other exceptions than `OAuthServerException` are faults of the server. Let the error handler of your framework log them and send a plain 500 response. Their messages can contain details of your database or configuration.

### The token endpoint

The client will request an access token using an authorization code so create an `/access_token` endpoint.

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
