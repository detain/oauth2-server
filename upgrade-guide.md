---
layout: default
title: Upgrade Guide
permalink: /upgrade-guide/
---

# Upgrade Guide

## 9.x &rarr; unreleased

This section describes the unreleased version of this fork. Most new features are opt-in, see [Supported RFCs and PSRs](/supported-standards/). The following changes can affect an existing application.

### Refresh Token Entity Interface

`RefreshTokenEntityInterface` has two new methods:

- `setScopeIdentifiers(array $scopeIdentifiers): void`
- `getScopeIdentifiers(): array`

`RefreshTokenTrait` implements both. If your entity does not use the trait, you have to add them.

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

`getNewToken()` of the access token repository is called one more time for requests with resources. It must not store anything.

### Access Token Validation

`BearerTokenValidator` now rejects JWTs without a `jti` or `scopes` claim, such as ID tokens that were signed with the same key. The access tokens of `AccessTokenTrait` have both. If your access token entity creates the JWT itself, make sure that they are there.

It also rejects [JWT profile access tokens](/authorization-server/jwt-access-tokens/), which need `JwtProfileTokenValidator`.

### Device Code Grant

- Confidential clients have to authenticate on the device authorization endpoint.
- `completeDeviceAuthorizationRequest()` throws an `OAuthServerException` if the code is expired, revoked or already completed by another user. Previously it accepted them.
- `persistDeviceCode()` is called when a client polls for a pending code, as before. Check that yours does not overwrite a decision that the user made in the meantime, see [Security hardening](/security-hardening/#device-codes).

### Errors of the Authorization Endpoint

If no grant can handle the `response_type` of an authorization request, the error is now `unsupported_response_type` (code 15). Previously it was `unsupported_grant_type` (code 2). A missing `client_id` is now reported as `invalid_request`, and no longer as `unsupported_grant_type`.

PKCE errors in authorization requests, such as a missing code challenge, now have the redirect URI of the client, so `generateHttpResponse()` redirects the user back to the client. Previously it returned a 400 response.

### Dependencies

`lcobucci/jwt` 5.6.3 or higher is required.

### Other Changes to Existing Behaviour

- Token responses include a `scope` parameter if the access token has scopes.
- Errors of the implicit grant are always added to the fragment of the redirect URI, also if you call `generateHttpResponse()` without `$useFragment`.
- A scope that is repeated in a request is looked up once, and passed to `finalizeScopes()` once.
- `isAuthCodeRevoked()` is called after the client, the redirect URI and the code verifier have been checked. Previously it was called before.
- Spaces at the start and end of the `password` and `state` parameters are preserved.
- A refresh token with a malformed payload is refused with `invalid_grant`. Previously it caused a `TypeError`.
- A `LogicException` from your repositories during a code exchange is no longer reported as an `invalid_request` error about decrypting the code.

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