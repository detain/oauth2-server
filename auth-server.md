---
layout: default
title: The Authorization Server
permalink: /authorization-server/
---

# The Authorization Server

The class `\League\OAuth2\Server\AuthorizationServer` handles the requests of clients, and issues access and refresh tokens. This page is an overview of its methods. The setup is described on the page of each [grant](/authorization-server/which-grant/).

## Settings

Call these methods when you create the server. The first two have to be called **before** you enable the grants, because each grant takes over the values at that moment.

| Method | What it does |
| --- | --- |
| `setDefaultScope()` | Sets the [default scope](#default-scope) |
| `revokeRefreshTokens()` | `false` leaves [used refresh tokens](/authorization-server/refresh-token-grant/#reuse-of-refresh-tokens) valid. This is not recommended |
| `enableGrantType()` | Enables a grant. The second argument is the lifetime of its access tokens, one hour by default. A grant that is not enabled is refused |
| `getEmitter()` | Returns the emitter for the [events](/authorization-server/events/) |

The unreleased version of this fork has more:

| Method | What it does |
| --- | --- |
| `enableDPoP()` | Accepts or requires [DPoP](/authorization-server/dpop/) |
| `enablePushedAuthorizationRequests()`, `requirePushedAuthorizationRequests()` | Accepts or requires [pushed authorization requests](/authorization-server/pushed-authorization-requests/) |
| `setClientAssertionValidator()` | Lets clients [authenticate with a signed JWT](/authorization-server/client-authentication/#private_key_jwt) |

### Default scope

~~~ php
$server->setDefaultScope('files:read files:list');
~~~

A request without a `scope` parameter is handled as if the client had asked for these scopes. Without a default scope, such a request has no scopes. It is not refused, and the token has none either, unless `finalizeScopes()` of your [scope repository](/scope-repository-interface/) adds some. The refresh token grant uses the scopes of the refresh token instead.

## Requests

Each endpoint is a route of your application that calls one or two of these methods. They throw an `OAuthServerException` if the request is not valid, and its method `generateHttpResponse()` returns the response for the client.

| Method | Endpoint |
| --- | --- |
| `respondToAccessTokenRequest()` | The token endpoint, for all grants |
| `validateAuthorizationRequest()`, `completeAuthorizationRequest()` | The [authorization endpoint](/authorization-server/auth-code-grant/#the-authorization-endpoint), for the authorization code and implicit grants |
| `respondToDeviceAuthorizationRequest()`, `completeDeviceAuthorizationRequest()` | The endpoint and the verification page of the [device code grant](/authorization-server/device-code-grant/) |
| `respondToPushedAuthorizationRequest()` | The endpoint for [pushed authorization requests](/authorization-server/pushed-authorization-requests/) |

[Revocation and introspection](/authorization-server/token-revocation-and-introspection/) have a server class of their own.
