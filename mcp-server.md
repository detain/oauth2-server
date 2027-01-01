---
layout: default
title: Using this library for an MCP server
permalink: /mcp-server/
---

# Using this library for an MCP server

_This page describes the unreleased version of this fork, and version 2026-07-28 of the [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)._

In the Model Context Protocol (MCP), a protected MCP server is a resource server, and the MCP client gets its tokens from an authorization server. This library can be used for both. They can run in the same application.

## What to combine

| The specification asks for | Use |
| --- | --- |
| Protected resource metadata, and a `401` that points to it | [`ProtectedResourceMetadata` and `setBearerChallenge()`](/resource-server/protected-resource-metadata/) |
| Scopes in the challenge, and a `403` for missing scopes | The `scopes` argument of `BearerChallenge`, and `insufficientScope()` |
| Authorization server metadata with `code_challenge_methods_supported` | [`AuthorizationServerMetadata`](/authorization-server/metadata/) |
| PKCE with `S256` | [`requireCodeChallengeForAllClients()` and `disablePlainCodeChallengeMethod()`](/security-hardening/) |
| `iss` in authorization responses | [`setIssuer()`](/security-hardening/#issuer-identification) |
| Tokens that are bound to the MCP server with `resource` | [Resource indicators](/authorization-server/resource-indicators/) with [JWT profile access tokens](/authorization-server/jwt-access-tokens/) |
| Refresh tokens at your discretion, and `offline_access` | A [refresh token policy](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token) |
| New refresh tokens on every use for public clients | On by default, see also [atomic single use](/security-hardening/#atomic-single-use) |

MCP clients always send the `resource` parameter. Your access token entity therefore has to implement `ResourceRestrictedTokenInterface`, or every authorization request fails.

## Authorization server

The access token entity and repository are those of [JWT profile access tokens](/authorization-server/jwt-access-tokens/), with the issuer `https://as.example.com` and the URL of the MCP server as the default audience.

~~~ php
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Metadata\AuthorizationServerMetadata;
use League\OAuth2\Server\RequestAccessTokenResourcesEvent;
use League\OAuth2\Server\RequestEvent;

$issuer = 'https://as.example.com';
$mcpServer = 'https://mcp.example.com/mcp';

// $server is the AuthorizationServer
$authCodeGrant = new AuthCodeGrant($authCodeRepository, $refreshTokenRepository, new \DateInterval('PT10M'));
$authCodeGrant->requireCodeChallengeForAllClients();
$authCodeGrant->disablePlainCodeChallengeMethod();
$authCodeGrant->setIssuer($issuer);
$server->enableGrantType($authCodeGrant, new \DateInterval('PT1H'));
$server->enableGrantType(new RefreshTokenGrant($refreshTokenRepository), new \DateInterval('PT1H'));

// Only issue tokens for the MCP server
$checkResources = function (RequestAccessTokenResourcesEvent $event) use ($mcpServer): void {
    if ($event->getResources() !== [$mcpServer]) {
        $event->denyRequest('Unknown or missing resource');
    }
};
$server->getEmitter()->addListener(RequestEvent::AUTHORIZATION_RESOURCES_RESOLVING, $checkResources);
$server->getEmitter()->addListener(RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING, $checkResources);

// Serve this at /.well-known/oauth-authorization-server
$serverMetadata = AuthorizationServerMetadata::fromAuthorizationServer($server, $issuer)
    ->setAuthorizationEndpoint($issuer . '/authorize')
    ->setTokenEndpoint($issuer . '/access_token')
    ->setScopesSupported(['files:read', 'files:write']);
~~~

## MCP server

~~~ php
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\Metadata\ProtectedResourceMetadata;
use League\OAuth2\Server\ResourceServer;

$issuer = 'https://as.example.com';
$mcpServer = 'https://mcp.example.com/mcp';

// Serve this at /.well-known/oauth-protected-resource/mcp
$resourceMetadata = (new ProtectedResourceMetadata($mcpServer))
    ->setAuthorizationServers([$issuer])
    ->setScopesSupported(['files:read']);

$resourceServer = new ResourceServer(
    $accessTokenRepository,
    $publicKeyPath,
    new JwtProfileTokenValidator($accessTokenRepository, $publicKeyPath, $issuer, $mcpServer)
);
$resourceServer->setBearerChallenge(new BearerChallenge(
    resourceMetadataUrl: ProtectedResourceMetadata::getWellKnownUrl($mcpServer),
    scopes: ['files:read']
));
~~~

Call `validateAuthenticatedRequest()` for every HTTP request to the MCP endpoint, or use the [PSR-15 middleware](/resource-server/securing-your-api/#setup). If a tool needs a scope that the token does not have, name all scopes that the client should ask for:

~~~ php
return $resourceServer
    ->insufficientScope(['files:read', 'files:write'], request: $request)
    ->generateHttpResponse($response);
~~~

Never pass the received token on to another API. If a tool has to call one for the user, the MCP server can get its own token for it with the [token exchange grant](/authorization-server/token-exchange-grant/). Register it as a confidential client for that, and let your policy only allow the APIs and scopes that the tools need.

If the MCP server asks the [introspection endpoint](/authorization-server/token-revocation-and-introspection/) about tokens, register it as a confidential client with its URL as the client identifier. It may then introspect the tokens that are bound to it. It can't use HTTP Basic, because of the colon in the URL, so it has to send its secret in the body (`client_secret_post`) or use `private_key_jwt`.

## Refresh tokens

Clients may ask for the scope `offline_access` if it is in `scopes_supported` of the authorization server metadata. If you use a [refresh token policy](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token) for that scope, add it there and let your scope repository accept it. Don't add it to the protected resource metadata or to the challenge of the MCP server.

## Not required, but useful

The specification does not mention these features. MCP clients that don't know them work as before, as long as you don't require them:

* [DPoP](/authorization-server/dpop/) for clients that support it. MCP clients are often public clients, whose stolen refresh tokens can otherwise be used by anyone.
* [`private_key_jwt`](/authorization-server/client-authentication/#private_key_jwt) for clients that run on a server. A client ID metadata document is public, so it can contain a public key but never a secret.
* [Step-up authentication](/authorization-server/step-up-authentication/) for tools that do something dangerous. In the specification, "step-up" means asking for more scopes, which is `insufficientScope()`.
* [Pushed authorization requests](/authorization-server/pushed-authorization-requests/). Publish the endpoint, and clients that support it can use it.

## What this library does not provide

* **Client registration.** The specification recommends client ID metadata documents, where the `client_id` is a URL. Your client repository has to fetch and validate the document and return a client entity for it. **Anyone can choose that URL.** Refuse addresses of your internal network, limit the size and the time, and show the host name of the `client_id` on the consent page. Then announce it with `setClientIdMetadataDocumentSupported()` on the server metadata. You can also register clients yourself. Dynamic client registration is not included.
* **OpenID Connect discovery.** It is not needed, because clients have to support the metadata of RFC 8414 too.
* **The login before a redirect.** With client ID metadata documents or dynamic registration, anyone can have a valid client. Let the user log in before you validate the authorization request, or your server becomes an [open redirector](/security-hardening/#redirects-before-the-login).
* **Redirect URI rules.** The specification only allows `https` and `localhost`, which you have to check when a client is registered. `http://127.0.0.1` and `http://[::1]` may use any port. `http://localhost` has to match a registered URI exactly, including the port. Any program on the computer of the user can receive a code at such an address, and call itself like a known client. So warn on the consent page if the redirect URI is a local one.

Resources are compared as exact strings. Use the URL of the MCP endpoint without a trailing slash, in lower case, and use the same string in the metadata, the listener and the validator.
