---
layout: default
title: Supported RFCs and PSRs
permalink: /supported-standards/
---

# Supported RFCs and PSRs

_This page describes the unreleased version of this fork. See the [upgrade guide](/upgrade-guide/) for what changed since 9.x._

"Always on" means that it works as soon as you enable a grant or use the resource server. "Opt-in" means that nothing changes until you do what the third column says.

## RFCs

| RFC | What this library covers | How to turn it on | Documentation |
| --- | --- | --- | --- |
| [6749](https://tools.ietf.org/html/rfc6749) OAuth 2.0 | Authorization code, implicit, password, client credentials and refresh token grants | Opt-in per grant, with `AuthorizationServer::enableGrantType()` | [Which grant?](/authorization-server/which-grant/) |
| [6750](https://tools.ietf.org/html/rfc6750) Bearer tokens | Tokens in the `Authorization` header. Tokens in the body or the query string are not accepted | Always on | [Securing your API](/resource-server/securing-your-api/) |
| 6750, section 3 | `WWW-Authenticate: Bearer` challenges, `invalid_token` and `insufficient_scope` errors | Opt-in, with `ResourceServer::setBearerChallenge()` | [Protected resource metadata](/resource-server/protected-resource-metadata/) |
| [7009](https://tools.ietf.org/html/rfc7009) Token revocation | Revocation endpoint for access and refresh tokens | Opt-in, with `TokenServer` | [Revocation and introspection](/authorization-server/token-revocation-and-introspection/) |
| [7519](https://tools.ietf.org/html/rfc7519) JSON Web Token | Access tokens are JWTs signed with RS256 | Always on with the access token traits | [Access token repository](/access-token-repository-interface/) |
| [7636](https://tools.ietf.org/html/rfc7636) PKCE | `S256` and `plain` code challenges in the authorization code grant | Always on, and required for public clients. Opt-in for confidential clients and for refusing `plain` | [Security hardening](/security-hardening/) |
| [7662](https://tools.ietf.org/html/rfc7662) Token introspection | Introspection endpoint for access and refresh tokens | Opt-in, with `TokenServer` | [Revocation and introspection](/authorization-server/token-revocation-and-introspection/) |
| [8252](https://tools.ietf.org/html/rfc8252) Native apps | Only section 7.3: any port is accepted for redirect URIs on `http://127.0.0.1` and `http://[::1]`. The rest of the URI has to match, and `localhost` gets no special treatment | Always on | [Authorization code grant](/authorization-server/auth-code-grant/) |
| [8414](https://tools.ietf.org/html/rfc8414) Authorization server metadata | Builds the metadata document from the enabled grants. Signed metadata is not supported | Opt-in, with `AuthorizationServerMetadata` | [Server metadata](/authorization-server/metadata/) |
| [8628](https://tools.ietf.org/html/rfc8628) Device authorization | Device authorization endpoint and device code grant. Codes can be made [strictly single use](/security-hardening/#device-codes) | Opt-in, by enabling `DeviceCodeGrant` | No page yet, see the [example](https://github.com/thephpleague/oauth2-server/blob/master/examples/public/device_code.php) |
| [8707](https://tools.ietf.org/html/rfc8707) Resource indicators | The `resource` parameter in all grants, kept through refreshes | Opt-in, with `ResourceRestrictedTokenInterface` on the access token entity. Without it, requests that send `resource` fail | [Resource indicators](/authorization-server/resource-indicators/) |
| [9068](https://tools.ietf.org/html/rfc9068) JWT access token profile | Issues and validates `at+jwt` access tokens, RS256 only | Opt-in, with `JwtProfileAccessTokenTrait` and `JwtProfileTokenValidator` | [JWT profile access tokens](/authorization-server/jwt-access-tokens/) |
| [9207](https://tools.ietf.org/html/rfc9207) Issuer identification | The `iss` parameter in authorization responses, including errors | Opt-in, with `setIssuer()` on the grant | [Security hardening](/security-hardening/#issuer-identification) |
| [9700](https://www.rfc-editor.org/rfc/rfc9700) Security best practice | Exact redirect URI matching, PKCE, refresh token rotation, atomic single use and reuse events. Sender-constrained tokens (DPoP, mTLS) are not supported | Partly always on, partly opt-in | [Security hardening](/security-hardening/) |
| [9728](https://tools.ietf.org/html/rfc9728) Protected resource metadata | Builds the metadata document and points to it from Bearer challenges. Signed metadata is not supported | Opt-in, with `ProtectedResourceMetadata` | [Protected resource metadata](/resource-server/protected-resource-metadata/) |

## PSRs

| PSR | How this library uses it |
| --- | --- |
| [PSR-4](https://www.php-fig.org/psr/psr-4/) Autoloading | `League\OAuth2\Server\` maps to `src/` |
| [PSR-7](https://www.php-fig.org/psr/psr-7/) HTTP messages | Every request and response is a PSR-7 object. You pass in the response to fill, the library does not create one |
| [PSR-12](https://www.php-fig.org/psr/psr-12/) Coding style | Checked in the build, except for the line length |
| [PSR-14](https://www.php-fig.org/psr/psr-14/) Event dispatcher | Through `league/event`. `getEventDispatcher()` returns a PSR-14 dispatcher and the events are stoppable. See [Domain events](/authorization-server/events/) |
| [PSR-20](https://www.php-fig.org/psr/psr-20/) Clock | Opt-in, with `setClock()` on a grant. See [Security hardening](/security-hardening/#injecting-a-clock) |

The middleware classes of this library are **not** [PSR-15](https://www.php-fig.org/psr/psr-15/) middleware. They are callables that take a request, a response and `$next`. In a PSR-15 application, call `ResourceServer::validateAuthenticatedRequest()` from your own middleware.
