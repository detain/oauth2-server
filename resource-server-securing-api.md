---
layout: default
title: Securing your API
permalink: /resource-server/securing-your-api/
---

# Securing your API

This library provides resource server middleware that can validate access tokens, for PSR-15 applications and for frameworks with the older double-pass signature.

## Setup

Wherever you intialize your objects, initialize a new instance of the resource server with the storage interfaces:

~~~ php
// Init our repositories
$accessTokenRepository = new AccessTokenRepository(); // instance of AccessTokenRepositoryInterface

// Path to authorization server's public key
$publicKeyPath = 'file:///path/to/public.key';
        
// Setup the authorization server
$server = new \League\OAuth2\Server\ResourceServer(
    $accessTokenRepository,
    $publicKeyPath
);
~~~

Then add the middleware to your stack. In a [PSR-15](https://www.php-fig.org/psr/psr-15/) application (unreleased version of this fork):

~~~ php
$middleware = new \League\OAuth2\Server\Middleware\ResourceServerRequestMiddleware(
    $server,
    $responseFactory // any PSR-17 response factory
);
~~~

If your framework uses callables that take a request, a response and `$next`:

~~~ php
new \League\OAuth2\Server\Middleware\ResourceServerMiddleware($server);
~~~

Both only let requests with a valid access token through, and answer the others with the error response. Without middleware, call `$server->validateAuthenticatedRequest($request)` yourself. It returns the request with the attributes below.

## Implementation

The authorization header on an incoming request will automatically be validated.

If the access token is valid the following attributes will be set on the ServerRequest:

* `oauth_access_token_id` - the access token identifier
* `oauth_client_id` - the client identifier
* `oauth_user_id` - the user identifier represented by the access token
* `oauth_scopes` - an array of string scope identifiers

Access tokens from the client credentials grant have no user. `oauth_user_id` is then equal to `oauth_client_id`, so [client and user identifiers must never overlap](/security-hardening/#client-and-user-identifiers).

If the authorization is invalid, `validateAuthenticatedRequest()` throws an instance of `OAuthServerException`: `accessDenied`, or `invalidToken` in the cases described below. The middleware turns it into a response.

The scopes are not checked. Compare `oauth_scopes` with what the operation needs in your own code.

_The following sections describe the unreleased version of this fork._

Depending on the token there are more attributes:

* `oauth_resource_indicators` - the [resources](/authorization-server/resource-indicators/) that the token is restricted to
* `oauth_acr` and `oauth_auth_time` - how and when the user [logged in](/authorization-server/step-up-authentication/)
* `oauth_actor` - who acts for the user, after a [token exchange](/authorization-server/token-exchange-grant/#delegation-and-impersonation)
* `oauth_dpop_jkt` - the key that the token is bound to, if [DPoP](/authorization-server/dpop/) is enabled

If the token does not have such a value, the validator also removes an attribute with this name that the request had before. So you can rely on them.

## Errors in your handlers

The middleware only handles errors of the token validation. It does not catch exceptions of your handler, not even an `OAuthServerException`. If a handler checks scopes or the [authentication of the user](/authorization-server/step-up-authentication/), it has to return the error response itself:

~~~ php
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

class DeleteFileHandler implements RequestHandlerInterface
{
    public function __construct(
        private ResourceServer $server,
        private ResponseFactoryInterface $responseFactory
    ) {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        try {
            if (!in_array('files:write', $request->getAttribute('oauth_scopes'), true)) {
                throw $this->server->insufficientScope(['files:write'], request: $request);
            }

            // The user must have logged in within the last 5 minutes
            $this->server->requireAuthentication($request, maxAge: 300);
        } catch (OAuthServerException $exception) {
            return $exception->generateHttpResponse($this->responseFactory->createResponse());
        }

        // delete the file

        return $this->responseFactory->createResponse(204);
    }
}
~~~

If many handlers do this, throw the exceptions there and put the `try` block into a middleware of your own, between `ResourceServerRequestMiddleware` and the handlers. Without either, access is still denied, but the client gets a general error, typically with the status 500.

## Other JWTs

The validator rejects JWTs without a `jti`, `scopes` or `aud` claim, such as ID tokens that were signed with the same key. The default access tokens always have all of them, even without any scope. If you create access tokens in another way, make sure that yours do too, and that `jti` is a string.

## Accept only tokens for this API

By default the resource server accepts every valid access token of the authorization server, also if the client got it for another API. If you use [resource indicators](/authorization-server/resource-indicators/), set the identifiers of this API on the validator:

~~~ php
$validator = new \League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator($accessTokenRepository);
$validator->setResourceIdentifiers(['https://api.example.com/v1']);

$server = new \League\OAuth2\Server\ResourceServer(
    $accessTokenRepository,
    $publicKeyPath,
    $validator
);
~~~

Tokens that are bound to another resource, or to none at all, are then rejected. Identifiers are compared as exact strings.

The same applies to `validateBearerToken()` of the validator, which checks a token that does not come from a request header. It also refuses JWT profile access tokens if resource identifiers are set.

## Send challenges

Call `setBearerChallenge()` to send a `WWW-Authenticate: Bearer` header with every rejected request. A rejected token then results in an `invalid_token` error instead of `access_denied`. `insufficientScope()` creates the 403 response for a token without the necessary scopes. See [Protected resource metadata](/resource-server/protected-resource-metadata/).

## Accept tokens that are bound to a key

A token that is bound to a [DPoP](/authorization-server/dpop/#resource-server) key is rejected until you call `enableDPoP()`, because the server can't check that the client has the key. Tokens that are bound to something else, such as a TLS client certificate, are always rejected, unless you check that yourself and say so with [`setOtherConfirmationMethods()`](/authorization-server/dpop/#tokens-that-are-bound-to-something-else) on the validator.

## Validate JWT profile access tokens

If the authorization server issues [JWT profile access tokens](/authorization-server/jwt-access-tokens/), pass a `JwtProfileTokenValidator` as the third argument instead:

~~~ php
$server = new \League\OAuth2\Server\ResourceServer(
    $accessTokenRepository,
    $publicKeyPath,
    new \League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator(
        $accessTokenRepository,
        $publicKeyPath,
        'https://as.example.com', // the issuer
        'https://api.example.com/v1' // the identifier of this API
    )
);
~~~

It rejects tokens with `invalid_token`, and sets `oauth_audience` in addition to the attributes above. It does not accept the default tokens, and the default validator does not accept JWT profile tokens.

## Custom claims

To add claims to the default access tokens, override `withJwtBuilder()` in your access token entity, which uses `AccessTokenTrait`:

~~~ php
protected function withJwtBuilder(\Lcobucci\JWT\Builder $builder): \Lcobucci\JWT\Builder
{
    return $builder->withClaim('tenant', 'acme');
}
~~~

The builder is immutable, so return the result. To read the claims, override `withValidatedRequest()` of the validator. It is called after the token has been validated:

~~~ php
class TenantTokenValidator extends \League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator
{
    protected function withValidatedRequest(
        \Psr\Http\Message\ServerRequestInterface $request,
        \Lcobucci\JWT\UnencryptedToken $token
    ): \Psr\Http\Message\ServerRequestInterface {
        return $request->withAttribute('tenant', $token->claims()->get('tenant'));
    }
}

$server = new \League\OAuth2\Server\ResourceServer(
    $accessTokenRepository,
    $publicKeyPath,
    new TenantTokenValidator($accessTokenRepository)
);
~~~

Access tokens are signed but not encrypted, so clients can read the claims. These two methods do not exist for JWT profile access tokens, which have [`getExtraClaims()`](/authorization-server/jwt-access-tokens/#changing-the-claims) instead.
