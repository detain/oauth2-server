---
layout: default
title: Upgrade Guide
permalink: /upgrade-guide/
---

# Upgrade Guide

## 9.x &rarr; unreleased

This section describes the unreleased version of this fork. Most new features are opt-in, see [Supported RFCs and PSRs](/supported-standards/). The following changes can affect an existing application. See [Installation](/installation/#the-unreleased-version) for how to get this version.

### Deployment and Rollback

**Don't run 9.5.0 or older and this version side by side on the same tokens.** An older version does not know the restrictions in authorization codes and refresh tokens, such as the [DPoP](/authorization-server/dpop/) key and the [resources](/authorization-server/resource-indicators/). It ignores them and issues unrestricted tokens, and the restriction is lost for good. Older resource servers also accept an access token that is bound to a key without the key.

To deploy:

1. Update the resource servers. They accept the access tokens of both versions.
2. Stop all authorization servers with the old version, and then start the new ones.
3. If that is not possible, update them one by one with the new features turned off. Without `ResourceRestrictedTokenInterface` on the access token entity, requests with a `resource` parameter fail in the meantime. Turn the features on when no old server is left.

To roll back, if you have used DPoP, resource indicators or step-up authentication:

1. Stop all servers with the new version.
2. Revoke the authorization codes, refresh tokens and access tokens that were issued since you turned the features on. Turning the features off is not enough, because the tokens exist already.
3. Start the old version. The users concerned have to log in to their clients again.

### Refresh Token Entity Interface

`RefreshTokenEntityInterface` has two new methods:

- `setScopeIdentifiers(array $scopeIdentifiers): void`
- `getScopeIdentifiers(): array`

`RefreshTokenTrait` implements both. If your entity does not use the trait, you have to add them. If it uses the trait and has a property `$scopeIdentifiers` of its own, PHP stops with a fatal error, unless the property is declared exactly as in the trait. Rename yours.

Refresh tokens now keep their original scopes when a client requests fewer scopes for the access token. Previously the new refresh token had the scopes of the new access token. If you have a custom response type that builds its own refresh token payload, take `scopes` from `getScopeIdentifiers()` of the refresh token instead of from the access token.

### The `resource` parameter

Requests with a `resource` parameter ([RFC 8707](https://tools.ietf.org/html/rfc8707)) used to be handled as if the parameter was not there. Now the access token is bound to the resource, which needs an access token entity that implements `ResourceRestrictedTokenInterface`. **If yours does not, such a request fails with a `LogicException`**, in the authorization code grant already before the user is asked for consent. Some clients, such as MCP clients, always send the parameter, so add the interface when you upgrade:

```patch
- class AccessTokenEntity implements AccessTokenEntityInterface
+ class AccessTokenEntity implements AccessTokenEntityInterface, ResourceRestrictedTokenInterface
  {
      use AccessTokenTrait, EntityTrait, TokenEntityTrait;
+     use ResourceRestrictedTokenTrait;
  }
```

Every well-formed URI is accepted as a resource until you add a listener. See [Resource indicators](/authorization-server/resource-indicators/), also for custom response types and for grants that override `issueAccessToken()`.

### Access Token Repository

`getNewToken()` of the access token repository is now called before the authorization code is used up or the old tokens are revoked, and one more time for requests with resources. It may be called for a token that is never issued, so it must not store anything.

### Access Token Validation

`BearerTokenValidator` now rejects JWTs without `scopes` or without a string as `jti`, such as ID tokens that were signed with the same key. The access tokens of `AccessTokenTrait` have both. If your access token entity creates the JWT itself, make sure that they are there.

It also rejects:

- JWTs without an audience (`aud`). Previously `oauth_client_id` was `null` for them.
- Tokens with a `cnf` claim, which are bound to a key. Those with a `jkt` member need [DPoP](/authorization-server/dpop/) on the resource server. This library only issues them if you enable DPoP on the authorization server. If you add another member yourself, such as `x5t#S256` for mutual TLS, **check it in your application and name it with `setOtherConfirmationMethods(['x5t#S256'])`** on the validator.
- [JWT profile access tokens](/authorization-server/jwt-access-tokens/) (`at+jwt`), which need `JwtProfileTokenValidator`.

The validators also remove request attributes that they know, such as `oauth_audience`, if the token does not have the value. Set attributes of your own after the validation, or give them other names.

### Device Code Grant

- Confidential clients have to authenticate on the device authorization endpoint.
- `completeDeviceAuthorizationRequest()` throws an `OAuthServerException` if the code is expired, revoked or already completed by another user. Previously it accepted them.
- `persistDeviceCode()` is called when a client polls for a pending code, as before. Check that yours does not overwrite a decision that the user made in the meantime, and never resets `revoked`, see [Device code grant](/authorization-server/device-code-grant/#the-entity-and-the-repository).

### Client Authentication

These changes apply to the token endpoint and to every other endpoint where clients authenticate:

- A confidential client that sends no secret now gets `invalid_client` with the status 401 (code 4). Previously it was `invalid_request` with the status 400 (code 3). The same goes for a request without a `client_id` whose `Authorization` header does not name a client. A request with neither still gets `invalid_request`.
- The event `client.authentication.failed` is emitted for these requests too. If you lock out or slow down clients with it, expect more events.
- **Requests with both a Basic header and a `client_secret` in the body are refused** with `invalid_request`, even if both are right. Previously the header was ignored. The same goes for a Basic header and a body with different client identifiers. Check your logs for such clients before you upgrade. The `client_id` alone may still be sent next to the header.
- A Basic header that can't be decoded, is empty or has no user name is refused with `invalid_client`. So is a second `Authorization` header next to a Basic header. Previously both were ignored if the body had credentials.
- **This also affects HTTP Basic that is meant for something else**, such as a proxy or the password of a staging site in front of the token endpoint. Its credentials now count as those of the client. Let the proxy remove the `Authorization` header after it has checked it, if your clients send their credentials in the body. Or protect the site in another way, for example by IP address. Overriding `getBasicAuthCredentials()` no longer makes the library ignore the header. If you can't change the proxy, pass the request without it: `$request->withoutHeader('Authorization')`. Then clients can't use HTTP Basic themselves.
- Requests with a `client_assertion` or `client_assertion_type` parameter are refused with `invalid_client`, unless you set a validator for them. Previously the parameters were ignored.

See [Client authentication](/authorization-server/client-authentication/).

### Scopes

Scopes may only have the characters that [RFC 6749](https://tools.ietf.org/html/rfc6749#section-3.3) allows: printable ASCII except for the space, `"` and `\`. Others are refused with `invalid_scope` before the scope repository is asked. If you have scopes with other characters, such as umlauts, rename them before you upgrade.

A `scope` parameter with more than 65,536 characters is refused with `invalid_request`.

The rule for characters also applies to authorization codes and refresh tokens that were issued earlier. A refresh token with such a scope is not used up by the failed request. The client can still use it if it sends a `scope` parameter without the affected scopes.

### Keys

- `AuthorizationServer`, `ResourceServer` and `TokenServer` throw a `LogicException` in the constructor if the key can't be used: an RSA key with less than 2048 bits, an [unsupported type of key](/installation/#which-keys-are-supported), a public key instead of a private one or the other way around. Previously the first request failed, after the access token had been stored. **If your access tokens are opaque or signed by your own code, such a key did no harm before.** Now you have to pass a supported one.
- If you implement `CryptKeyInterface` yourself, `getKeyContents()` is now called in these constructors.
- A key that can't be read is no longer shown in stack traces and PHP warnings. The path of a key file can't contain line breaks any more.
- If a key file has a private key and also a public key or certificate, only the private key counts as private. A public block with text behind its `-----END ...-----` line is skipped, so put nothing there.
- `CryptKey` raises a notice for a public key file only if everybody can write it. Previously it did for all public keys that everybody can read. If you turned off the check because of that, you can turn it on again.

### Implicit Grant

The second argument of `ImplicitGrant`, `$queryDelimiter`, is deprecated. Anything but `#` throws a `LogicException`, because access tokens must not be in the query string. Remove the argument.

### Errors of the Authorization Endpoint

If no grant can handle the `response_type` of an authorization request, the error is now `unsupported_response_type` (code 15). Previously it was `unsupported_grant_type` (code 2). A missing `client_id` is now reported as `invalid_request`, and no longer as `unsupported_grant_type`.

PKCE errors in authorization requests, such as a missing code challenge, now have the redirect URI of the client, so `generateHttpResponse()` redirects the user back to the client. Previously it returned a 400 response.

### Dependencies

`lcobucci/jwt` 5.6.3 or 5.7.1 and higher is required. 5.7.0 is excluded because of a bug in checking critical header extensions. `psr/http-factory` and `psr/http-server-handler` are new direct dependencies. They only have interfaces, for the new PSR-15 middleware.

### Custom Grants and Response Types

- Every token request, and the completion of every authorization request, runs on a copy of the grant. If your own grant collects something in a property, such as a counter, it is lost after the request. Keep it in an object that the grant refers to.
- `AbstractGrant` has more protected methods, such as `prepareAccessToken()`, `issueRefreshTokenWithScopes()`, `resolveResources()`, `getScopeIdentifiers()` and `now()`. `BearerTokenResponse` has `getTokenType()`, `getIssuedTokenType()`, `getRefreshTokenBinding()` and `getRefreshTokenMayAct()`, among others. If your class already has a method with the name of one of them, rename yours.
- An override of `issueRefreshToken()` still works. If it creates the refresh token itself instead of calling the parent method, two things are different from the default:
  - On a refresh with fewer scopes, the token gets its original scopes only after your method has returned. A repository that stores the scopes in `persistNewRefreshToken()` sees the fewer ones of the access token. The client still gets the right ones, because they are in the token.
  - A [refresh token policy](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token) is not asked.
- **If you override `completeAuthorizationRequest()` or build your own payload of authorization codes or refresh tokens**, it has to keep the resources and the authentication of the user, if the request has them. Refresh tokens also have to keep the `may_act` claim of the access token. A `LogicException` is thrown otherwise. See [Custom grants](/authorization-server/custom-grants/#subclasses-of-the-existing-grants).

### Other Changes to Existing Behaviour

- Token responses include a `scope` parameter if the access token has scopes.
- Errors of the implicit grant are always added to the fragment of the redirect URI, also if you call `generateHttpResponse()` without `$useFragment`.
- A scope that is repeated in a request is looked up once, and passed to `finalizeScopes()` once.
- `isAuthCodeRevoked()` is called after the client, the redirect URI and the code verifier have been checked. Previously it was called before.
- An authorization code with a code challenge but without a method is refused with `invalid_grant`. Previously the code verifier was not checked. This only affects you if you create the `AuthorizationRequest` yourself: call `setCodeChallengeMethod()` after `setCodeChallenge()`.
- Spaces at the start and end of the `password` and `state` parameters are preserved.
- Authorization codes and refresh tokens with more than 2,097,152 characters are refused with `invalid_grant`.
- If the user denied the request of a device, `access_denied` has the status 400. Previously it was 401.
- A refresh token with a malformed payload is refused with `invalid_grant`. Previously it caused a `TypeError`.
- A `LogicException` from your repositories, or from a listener for a reused code, is no longer reported as an `invalid_request` error about decrypting the code.

## 7.x.x &rarr; 8.x.x

Version `8.x.x` requires PHP 7.1.0 or higher. This is a major release so contains some breaking changes from version
`7.x.x`. Please read the following notes carefully when upgrading your system.

### Public Key Code Exchange (PKCE)
The `enableCodeExchangeProof` flag has been removed from the AuthCodeGrant. This flag was used to determine whether PKCE
checks should be enabled on the server. The server will now initiate PKCE checks whenever a client sends a _code
challenge_.

The _AuthCodeGrant_ has a new flag, `requireCodeChallengeForPublicClients`. The flag defaults to true and requires all
public clients to provide a PKCE code challenge when requesting an access token. If you want to disable this, you can
call the function `disableRequireCodeChallengeForPublicClients()` which will set the flag to false. For security, we 
recommend you keep this flag set to true.

#### Client Entity Interface
To identify a client as public or confidential, version 8 of the server calls the new `isConfidential()` function. You
will need to update your client entity implementation to include this new function.

### Invalid User for Password Grant
If a user cannot be validated when using the _Password Grant_, the server will return an `invalid_grant` error.
Previously the server returned an `invalid_credentials` error. You should notify or update any clients that might expect
 to receive an `invalid_credentials` error in this scenario.

### Crypt Trait
The `encrypt()` and `decrypt()` functions now throw exceptions if no encryption key is set when running these functions.

### Access Tokens
Access tokens no longer have the function `convertToJwt()`. This has been replaced with the magic method `__toString()`.

### DateTimeImmutable
Most instances of `DateTime` have been replaced with `DateTimeImmutable` instances. You should change your code to use
`DateTimeImmutable` where the library has made these changes. The affected interfaces and their functions are as
follows:

#### RefreshTokenEntityInterface
- `getExpiryDateTime()`
- `setExpiryDateTime()`

#### TokenInterface
- `getExpiryDateTime()`
- `setExpiryDateTime()`

Please note that any traits that implement these interfaces have also been updated.

### JWT Headers

We no longer set the JTI claim in the header of an issued JWT. The JTI claim is now only present in the payload of the 
JWT. If any of your code retrieved the JTI from the header, you must update it to retrieve this claim from the payload.

## 6.x.x &rarr; 7.x.x

Version `7.x.x` requires PHP 7.0.0 or higher. This version is not backwards compatible with version `6.x.x` of the library.

The interface for `getClientEntity()` in the `clientRepositoryInterface` has changed. The `$grantType` argument must now default to `null`.

```patch
  public function getClientEntity(
      $clientIdentifier,
-     $grantType,
+     $grantType = null,
      $clientSecret = null,
      $mustValidateSecret = true
  );
```
Please see the [changelog](https://github.com/thephpleague/oauth2-server/blob/master/CHANGELOG.md) for a complete list of all changes.

## 5.1.x &rarr; 6.x.x

Version `6.x.x` is not backwards compatible with version `5.1.x` but only requires you to make one line of code change:

```patch
  $server = new AuthorizationServer(
      $clientRepository,
      $accessTokenRepository,
      $scopeRepository,
      $privateKeyPath,
+     'lxZFUEsBCJ2Yb14IF2ygAHI5N4+ZAUXXaSeeJm6+twsUmIen'
-      $publicKeyPath
  );
```

All you need to do is replace the public key that was being passed into the constructor of `AuthorizationServer` with a 32 bit encryption key.

To generate an encryption key for the `AuthorizationServer` run the following command in the terminal:

~~~ shell
php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
~~~ 