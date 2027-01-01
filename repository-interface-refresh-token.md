---
layout: default
title: RefreshTokenRepositoryInterface documentation
permalink: /refresh-token-repository-interface/
---

# Refresh Token Repository Interface

## getNewRefreshToken() : RefreshTokenEntityInterface

This method should return an implementation of `\League\OAuth2\Server\Entities\RefreshTokenEntityInterface`, or `null` to not issue a refresh token. You can use the following traits to help you implement the required methods from that interface:

* `League\OAuth2\Server\Entities\Traits\RefreshTokenTrait`
* `League\OAuth2\Server\Entities\Traits\EntityTrait`

## persistNewRefreshToken() : void

When a new refresh token is created this method will be called. **Store the token.** Otherwise the library can't find out that it was used or revoked, and it can be used again until it expires.

The refresh token entity passed in has a number of methods you can call which contain data worth saving to a database:

* `getIdentifier() : string` this is randomly generated unique identifier (of 80+ characters in length) for the refresh token.
* `getExpiryDateTime() :  \DateTimeImmutable` the expiry date and time of the refresh token.
* `getAccessToken()->getIdentifier() : string` the linked access token's identifier.
* `getScopeIdentifiers() : string[]` the scopes of the refresh token (unreleased version). These are the original scopes, the access token may have fewer.

The refresh tokens contain an expiry date and so will be rejected automatically if used when expired. You can safely clean up expired refresh tokens from your database.

## revokeRefreshToken() : void

This method is called when a refresh token is used to reissue an access token. The original refresh token is revoked and a new refresh token is issued.

It is also called by the [revocation endpoint](/authorization-server/token-revocation-and-introspection/), and after `claimRefreshToken()` if you implement that. The token may already be revoked then, and that must not cause an error.

## isRefreshTokenRevoked() : boolean

This method is called when an refresh token is used to issue a new access token. Return `true` if the refresh token has been used or revoked, **and also if it is not in your table**. If the token is still valid return `false`.

If you turned off the revocation of used refresh tokens, a used token is still valid.

**This method must not have side effects.** Some implementations mark the token as used here, to stop two requests from using the same token. That goes wrong with the [introspection endpoint](/authorization-server/token-revocation-and-introspection/), which calls this method to report the state of a token and would use it up. Also, the library calls this method before it has validated the whole request. Use `claimRefreshToken()` instead.

## claimRefreshToken() : boolean (optional)

_This method is in the unreleased version of this fork._

Implement `\League\OAuth2\Server\Repositories\RefreshTokenClaimRepositoryInterface` in addition to this interface to make sure that two requests at the same moment can't use the same refresh token. The method marks the token as used in one atomic operation. Return `true` if this call did that, and `false` if the token was already used, was revoked or does not exist.

See [Security hardening](/security-hardening/#atomic-single-use) for an example. If you turned off the revocation of used refresh tokens, the method is only called when your [refresh token policy](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token) refuses the token.

## shouldIssueRefreshToken() : boolean (optional)

_This method is in the unreleased version of this fork._

Implement `\League\OAuth2\Server\Repositories\RefreshTokenPolicyInterface` in addition to this interface to decide per token whether the client gets a refresh token, for example only with the scope `offline_access`. See [Refresh token grant](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token).
