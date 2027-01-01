---
layout: default
title: AccessTokenRepositoryInterface documentation
permalink: /access-token-repository-interface/
---

# Access Token Repository Interface

## getNewToken() : AccessTokenEntityInterface

This method should return an implementation of `\League\OAuth2\Server\Entities\AccessTokenEntityInterface`. You can use the following traits to help you implement the required methods from that interface:

* `League\OAuth2\Server\Entities\Traits\AccessTokenTrait`
* `League\OAuth2\Server\Entities\Traits\EntityTrait`
* `League\OAuth2\Server\Entities\Traits\TokenEntityTrait`

The library does not set the client, the scopes and the user identifier on the entity. Do that here, with the arguments of this method.

Don't store the token here but in `persistNewAccessToken()`. In the unreleased version of this fork, this method is also called to check whether a token can be issued at all, before a code is used up or old tokens are revoked. So it may be called for a token that is never issued.

The unreleased version of this fork has optional additions for the entity:

* `League\OAuth2\Server\Entities\Traits\JwtProfileAccessTokenTrait` can replace `AccessTokenTrait` to issue standard [JWT profile access tokens](/authorization-server/jwt-access-tokens/)
* `League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface` and `ResourceRestrictedTokenTrait` are required if clients send the `resource` parameter, see [Resource indicators](/authorization-server/resource-indicators/)
* `DPoPBoundTokenInterface` and `DPoPBoundTokenTrait` for tokens that are bound to a key of the client, see [DPoP](/authorization-server/dpop/)
* `AuthenticationContextAwareInterface` and `AuthenticationContextAwareTrait` for the `acr` and `auth_time` claims, see [Step-up authentication](/authorization-server/step-up-authentication/)
* `DelegatedTokenInterface` and `DelegatedTokenTrait` for the `act` claim, see [Token exchange grant](/authorization-server/token-exchange-grant/)
* `MayActTokenInterface` and `MayActTokenTrait` for the `may_act` claim, see [Token exchange grant](/authorization-server/token-exchange-grant/#delegation-and-impersonation)
* `SelfCheckingAccessTokenInterface` if your entity can't always be turned into a token. Its method `assertCanBeIssued()` throws a `LogicException` then, before old tokens are revoked. [JWT profile access tokens](/authorization-server/jwt-access-tokens/) should use it

They can be combined. The interfaces are in `League\OAuth2\Server\Entities`, and the traits in `League\OAuth2\Server\Entities\Traits`. Don't set the actor, `may_act`, the resources or the authentication context in this method. The grants do that, and some of them fail if they find other values.

To add your own claims to the default access tokens, see [Custom claims](/resource-server/securing-your-api/#custom-claims).

## persistNewAccessToken() : void

When a new access token is created this method will be called. Store the token if you want to be able to revoke it, for example when its refresh token is used, at logout or when a code was [used twice](/security-hardening/#reuse-events). If you don't, an access token is valid until it expires.

The access token entity passed in has a number of methods you can call which contain data worth saving to a database:

* `getIdentifier() : string` this is randomly generated unique identifier (of 80+ characters in length) for the access token. You can [change its format](/authorization-server/custom-token-identifier-generator/).
* `getExpiryDateTime() :  \DateTimeImmutable` the expiry date and time of the access token.
* `getUserIdentifier() : string|null` the user identifier represented by the access token. 
* `getScopes() : ScopeEntityInterface[]` an array of scope entities
* `getClient()->getIdentifier() : string` the identifier of the client who requested the access token.

JWT access tokens contain an expiry date and so will be rejected automatically when used. You can clean up expired access tokens from your database. If your resource server has a [tolerance for clock differences](/authorization-server/jwt-access-tokens/#validating-the-tokens), it accepts them a little longer, so wait for that time before you delete them.

## revokeAccessToken() : void

This method is called when a refresh token is used to reissue an access token. The original access token is revoked and a new access token is issued.

It is also called by the [revocation endpoint](/authorization-server/token-revocation-and-introspection/), possibly for a token that is already revoked. That must not cause an error.

## isAccessTokenRevoked() : boolean

This method is called when an access token is validated by the resource server middleware. Return `true` if the access token has been revoked before it expired. If the token is still valid return `false`. If you store all access tokens, also return `true` for one that is not in your table.
