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
| New refresh tokens on every use for public clients | On by default, see also [atomic single use](/security-hardening/#atomic-single-use) |

MCP clients always send the `resource` parameter. Your access token entity therefore has to implement `ResourceRestrictedTokenInterface`, or every authorization request fails.

## Authorization server

The access token entity and repository are those of [JWT profile access tokens](/authorization-server/jwt-access-tokens/), with the issuer `https://as.example.com`.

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

Call `validateAuthenticatedRequest()` for every HTTP request to the MCP endpoint. If a tool needs a scope that the token does not have, respond with `$resourceServer->insufficientScope(['files:write'])`.

Never pass the received token on to another API.

If the MCP server asks the [introspection endpoint](/authorization-server/token-revocation-and-introspection/) about tokens, register it as a confidential client with its URL as the client identifier. It may then introspect the tokens that are bound to it.

## What this library does not provide

* **Client registration.** The specification recommends client ID metadata documents, where the `client_id` is a URL. Your client repository has to fetch and validate the document and return a client entity for it. Then announce it with `setClientIdMetadataDocumentSupported()` on the server metadata. You can also register clients yourself. Dynamic client registration is not included.
* **OpenID Connect discovery.** It is not needed, because clients have to support the metadata of RFC 8414 too.
* **Redirect URI rules.** The specification only allows `https` and `localhost`, which you have to check when a client is registered. `http://127.0.0.1` and `http://[::1]` may use any port. `http://localhost` has to match a registered URI exactly, including the port.

Resources are compared as exact strings. Use the URL of the MCP endpoint without a trailing slash, in lower case, and use the same string in the metadata, the listener and the validator.
