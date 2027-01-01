---
layout: default
title: Protected resource metadata and Bearer challenges
permalink: /resource-server/protected-resource-metadata/
---

# Protected resource metadata and Bearer challenges

_This page describes the unreleased version of this fork._

With [RFC 9728](https://tools.ietf.org/html/rfc9728) an API publishes which authorization servers it trusts and which scopes it knows. Clients find that document through the `WWW-Authenticate` header of a rejected request, as defined in [RFC 6750](https://tools.ietf.org/html/rfc6750) section 3. By default the resource server sends neither.

## Publishing the metadata

~~~ php
use League\OAuth2\Server\Metadata\ProtectedResourceMetadata;

$metadata = (new ProtectedResourceMetadata('https://api.example.com/v1'))
    ->setAuthorizationServers(['https://as.example.com'])
    ->setScopesSupported(['files:read', 'files:write'])
    ->setResourceName('Example API');
~~~

Serve it at the well-known URL of the resource. The well-known part goes between the host and the path, and the endpoint must be reachable without an access token:

~~~ php
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

// ProtectedResourceMetadata::getWellKnownUrl('https://api.example.com/v1') returns
// https://api.example.com/.well-known/oauth-protected-resource/v1
$app->get('/.well-known/oauth-protected-resource/v1', function (ServerRequestInterface $request, ResponseInterface $response) use ($metadata) {
    return $metadata->generateHttpResponse($response);
});
~~~

~~~ json
{
  "resource": "https://api.example.com/v1",
  "bearer_methods_supported": ["header"],
  "authorization_servers": ["https://as.example.com"],
  "scopes_supported": ["files:read", "files:write"],
  "resource_name": "Example API"
}
~~~

`bearer_methods_supported` is `["header"]` by default, because that is the only place where this library looks for a token. The class has a setter for every parameter of the RFC except signed metadata. If you use [DPoP](/authorization-server/dpop/), set `setDpopSigningAlgValuesSupported()` to the algorithms of your proof validator, and `setDpopBoundAccessTokensRequired(true)` if the API requires it. `setAdditionalMember()` sets other parameters and translations, such as `resource_name#it`. Caching and CORS headers are up to your application.

**Publishing the document does not make the resource server check anything.** To refuse tokens that were issued for another API, also call [`setResourceIdentifiers()`](/resource-server/securing-your-api/#accept-only-tokens-for-this-api), or use JWT profile access tokens.

## Sending challenges

~~~ php
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\Metadata\ProtectedResourceMetadata;

// $server is the ResourceServer
$server->setBearerChallenge(new BearerChallenge(
    realm: 'api',
    resourceMetadataUrl: ProtectedResourceMetadata::getWellKnownUrl('https://api.example.com/v1'),
    scopes: ['files:read']
));
~~~

All three arguments are optional, but at least one is needed. Exceptions that `validateAuthenticatedRequest()` throws for a rejected request now carry the challenge, so it also works with the [middleware](/resource-server/securing-your-api/#setup).

A request without a Bearer token gets a challenge without an error code:

~~~ http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="api", scope="files:read", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"
~~~

If there was a token, but it is expired, revoked or malformed, the header also has `error="invalid_token"` and an `error_description`. The error in the JSON body changes from `access_denied` to `invalid_token`.

If you throw exceptions in a validator of your own:

* An `access_denied` error with the status 403 for a request with a token gets no challenge, because a new token would not help.
* An exception of a subclass of `OAuthServerException` is not turned into `invalid_token`. Use that error type yourself if you want it.
* If you changed the payload with `setPayload()`, it is kept. An `error_description` that you removed is not in the header either.

## Insufficient scope

The library does not know which scopes an operation needs. Check them yourself, and use `insufficientScope()` to create the 403 response:

~~~ php
if (!in_array('files:write', $request->getAttribute('oauth_scopes'), true)) {
    return $server
        ->insufficientScope(['files:write'], 'File write permission required', request: $request)
        ->generateHttpResponse($response);
}
~~~

~~~ http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer realm="api", error="insufficient_scope", error_description="File write permission required", scope="files:write", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"
~~~

List all scopes that the operation needs, not only the missing ones. The `request` is the validated one. It is only needed with DPoP, so that a client with a bound token gets a DPoP challenge. If you throw the exception instead, catch it in your application: neither middleware class handles exceptions of your handlers. See [Errors in your handlers](/resource-server/securing-your-api/#errors-in-your-handlers).

## What can go wrong

* Clients require `resource` to be identical to the identifier they use, and strict ones to the URL that they requested. Use the same string here, for the [resource identifiers](/resource-server/securing-your-api/) of the validator and in the documentation of your API.
* The resource identifier and the authorization servers have to be `https` URLs without a fragment. Invalid values throw an `InvalidArgumentException`.
* Some web servers remove the `Authorization` header. Every request then looks like one without a token.
