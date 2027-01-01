---
layout: default
title: Authorization server metadata
permalink: /authorization-server/metadata/
---

# Authorization server metadata

_This page describes the unreleased version of this fork._

Clients can read the endpoints and features of an authorization server from a JSON document at a well-known URL, as defined in [RFC 8414](https://tools.ietf.org/html/rfc8414). `AuthorizationServerMetadata` builds that document from the grants that you enabled, so that it matches what the server does.

## Setup

Create the metadata after all grants have been enabled and configured, because the configuration is read at that moment. The library does not know your URLs, so set the endpoints yourself:

~~~ php
use League\OAuth2\Server\Metadata\AuthorizationServerMetadata;

// $server is the AuthorizationServer
$metadata = AuthorizationServerMetadata::fromAuthorizationServer($server, 'https://as.example.com')
    ->setAuthorizationEndpoint('https://as.example.com/authorize')
    ->setTokenEndpoint('https://as.example.com/access_token')
    ->setScopesSupported(['files:read', 'files:write']);
~~~

Then serve it at the well-known URL:

~~~ php
$app->get('/.well-known/oauth-authorization-server', function (ServerRequestInterface $request, ResponseInterface $response) use ($metadata) {
    return $metadata->generateHttpResponse($response);
});
~~~

With the authorization code and refresh token grants enabled, the response is:

~~~ json
{
  "issuer": "https://as.example.com",
  "authorization_endpoint": "https://as.example.com/authorize",
  "token_endpoint": "https://as.example.com/access_token",
  "scopes_supported": ["files:read", "files:write"],
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
  "code_challenge_methods_supported": ["S256", "plain"]
}
~~~

Caching and CORS headers are up to your application.

### The well-known URL

If the issuer has a path, the well-known part goes between the host and the path. `getWellKnownUrl()` returns the right URL:

~~~ php
AuthorizationServerMetadata::getWellKnownUrl('https://as.example.com/tenant1');
// https://as.example.com/.well-known/oauth-authorization-server/tenant1
~~~

## What is derived from the server

* `grant_types_supported` - the identifiers of the enabled grants, including custom ones
* `response_types_supported` and `response_modes_supported` - from the authorization code and implicit grants
* `code_challenge_methods_supported` - the PKCE methods that the authorization code grant accepts
* `token_endpoint_auth_methods_supported` - `client_secret_basic` and `client_secret_post`, plus `none` if the authorization code, device code, password or refresh token grant is enabled
* `authorization_response_iss_parameter_supported` - if [`setIssuer()`](/security-hardening/#issuer-identification) was called on every enabled grant that uses the authorization endpoint

Call `setTokenEndpointAuthMethodsSupported()` if you have no public clients, or if a custom grant authenticates clients in another way.

A custom grant that uses the authorization endpoint can implement `League\OAuth2\Server\Metadata\AuthorizationEndpointMetadataInterface` to have its response types, response modes and code challenge methods included.

## Other endpoints

Everything else has to be set by you. For example, if you use the [token server](/authorization-server/token-revocation-and-introspection/):

~~~ php
$metadata
    ->setRevocationEndpoint('https://as.example.com/revoke_token')
    ->setRevocationEndpointAuthMethodsSupported(['client_secret_basic', 'client_secret_post', 'none'])
    ->setIntrospectionEndpoint('https://as.example.com/introspect_token')
    ->setIntrospectionEndpointAuthMethodsSupported(['client_secret_basic', 'client_secret_post']);
~~~

**Set the authentication methods together with the revocation endpoint.** If `revocation_endpoint_auth_methods_supported` is missing, clients assume that only `client_secret_basic` is accepted. Include `none` if public clients may revoke their tokens. The introspection endpoint does not accept public clients, so don't list `none` there.

There are also setters for `device_authorization_endpoint`, `jwks_uri`, `registration_endpoint`, `protected_resources` and the remaining members of RFC 8414. They only publish a value, they do not add the feature to the server. `setAdditionalMember()` sets members from other specifications.

If you enable the device code grant, remember to call `setDeviceAuthorizationEndpoint()`. The library does not check this.

## What can go wrong

* Clients compare the issuer character by character, so `https://as.example.com` and `https://as.example.com/` are two different issuers. Use the same string everywhere.
* `fromAuthorizationServer()` throws a `LogicException` if no grant is enabled, or if a grant was given another issuer with `setIssuer()`.
* Setters throw an `InvalidArgumentException` for invalid values. Endpoints and the issuer have to be `https` URLs.
* `generateHttpResponse()` and `toArray()` throw a `LogicException` if the document is incomplete, for example if the token endpoint is missing.
