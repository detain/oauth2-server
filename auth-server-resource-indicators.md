---
layout: default
title: Resource indicators
permalink: /authorization-server/resource-indicators/
---

# Resource indicators

_This page describes the unreleased version of this fork._

With [RFC 8707](https://tools.ietf.org/html/rfc8707) a client uses the `resource` parameter to name the API it wants a token for. The access token is then bound to that API, and another API can refuse it. All grants of this library support the parameter. [Custom grants](/authorization-server/custom-grants/#checklist) have to call the methods for it.

Binding a token takes three steps: let the access token carry the resources, decide which resources are allowed, and check them in the resource server.

**If a client sends `resource` and you have not done the first step, the request fails with a `LogicException`.** That already happens at the authorization request, before the user is asked for consent. At the token endpoint it happens before a code or refresh token is used up. Requests without the parameter are not affected.

## 1. Let the access token carry the resources

Implement `ResourceRestrictedTokenInterface` on your access token entity. The trait has the implementation:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\ResourceRestrictedTokenTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class AccessTokenEntity implements AccessTokenEntityInterface, ResourceRestrictedTokenInterface
{
    use AccessTokenTrait;
    use EntityTrait;
    use ResourceRestrictedTokenTrait;
    use TokenEntityTrait;
}
~~~

To check this early, the library calls `getNewToken()` of your [access token repository](/access-token-repository-interface/) one more time per request with resources. That token is not persisted or sent to the client, so `getNewToken()` must not store anything. Don't set the resources there either.

With `AccessTokenTrait`, the resources go into a custom `resource` claim and `aud` remains the client identifier. A resource server that only looks at `aud` does not see the restriction. If you need the resources in `aud`, use [JWT profile access tokens](/authorization-server/jwt-access-tokens/).

## 2. Decide which resources are allowed

**Without a listener, every well-formed URI is accepted as a resource.** With `AccessTokenTrait`, a client can only narrow its token that way. With [JWT profile access tokens](/authorization-server/jwt-access-tokens/) the resources become the audience, so **the client chooses which APIs accept its token**. The listener is a security requirement then.

Subscribe to the event that is emitted before an access token is issued, also when a token is refreshed:

~~~ php
use League\OAuth2\Server\RequestAccessTokenResourcesEvent;
use League\OAuth2\Server\RequestEvent;

$checkResources = function (RequestAccessTokenResourcesEvent $event): void {
    $known = ['https://api.example.com/v1', 'https://files.example.com'];

    if (array_diff($event->getResources(), $known) !== []) {
        $event->denyRequest('Unknown resource'); // responds with invalid_target
    }
};

$server->getEmitter()->addListener(RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING, $checkResources);
$server->getEmitter()->addListener(RequestEvent::AUTHORIZATION_RESOURCES_RESOLVING, $checkResources);
~~~

The second event is emitted for authorization requests of the authorization code grant. With it, a client with an unknown resource is sent back before the user sees a consent screen. The implicit grant has no token request, so it emits `ACCESS_TOKEN_RESOURCES_RESOLVING` with the authorization request.

The event has these methods:

* `getClient()`, `getScopes()`, `getResources()` and `getRequest()`
* `getUserIdentifier()` - `null` for client credentials, and for authorization requests because the user is not known yet
* `setResources(array $resources)` - narrow the list, or set a default if the client did not send one. Removing all requested resources denies the request
* `removeRestriction()` - issue an unrestricted token although resources were requested. In `ACCESS_TOKEN_RESOURCES_RESOLVING` this applies to one access token, and you have to repeat it on every refresh. In `AUTHORIZATION_RESOURCES_RESOLVING` it applies to the whole grant. A client that repeats its `resource` in the token request then gets `invalid_target`, so use the first event if your clients do that
* `denyRequest(?string $reason = null)` - refuse the request with an `invalid_target` error. The reason is sent to the client as `hint`

What the listener sets is trusted. The library does not compare it with the resources that the user approved.

For the consent screen, `$authRequest->getResources()` returns the resources of the authorization request.

## 3. Check them in the resource server

~~~ php
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\ResourceServer;

$validator = new BearerTokenValidator($accessTokenRepository);
$validator->setResourceIdentifiers(['https://api.example.com/v1']);

$server = new ResourceServer($accessTokenRepository, $publicKeyPath, $validator);
~~~

The resource server now rejects tokens that are bound to something else, and also tokens without any resource. **Without `setResourceIdentifiers()` nothing is checked**, also if you publish the identifier in the [metadata](/resource-server/protected-resource-metadata/). The resources are only available as the `oauth_resource_indicators` request attribute.

## Narrowing and refreshing

A client can ask for several resources in the authorization request and for a part of them in each token request:

* Without `resource` in the token request, the access token is bound to everything that was granted.
* A resource that was not part of the authorization request is refused with `invalid_target`.
* The refresh token keeps all resources of the grant, so the client can get a token for another granted resource later.

Authorization codes and refresh tokens that were issued without a resource stay unrestricted. Asking for a resource with one of them is refused with `invalid_target`.

## What can go wrong

* Resources are compared as exact strings. `https://api.example.com` and `https://api.example.com/` are different. Publish one form and use it everywhere.
* A resource has to be an absolute URI without a fragment. This library also refuses user information in the URI, and brackets anywhere but around an IP address.
* A request can have at most 50 `resource` values with up to 8000 characters each. More are refused with `invalid_target`. A subclass of a grant can change the limits with the constants `MAX_RESOURCE_INDICATORS` and `MAX_RESOURCE_INDICATOR_LENGTH`. If the query or body of a request with a `resource` has more than 256 KiB, the status is 413.
* The RFC repeats the parameter for several values (`resource=a&resource=b`), of which PHP only keeps the last. The library reads the others from the URI, or from a form-encoded body if that is seekable. If it can't, the token is bound to the last resource only, or to none if the last value is empty (`resource=a&resource=`). `resource[]=a&resource[]=b` always works.
* The device code grant takes `resource` in the token request. In the device authorization request it is refused.
* A custom response type that does not extend `BearerTokenResponse` has to implement `GrantedResourcesAwareInterface`. The refresh token needs the list as `resources`, or the restriction is lost on refresh. The library can't detect that in such a class.
* A subclass of `BearerTokenResponse` that builds its own refresh token payload has to add `$this->getRefreshTokenResources()` to it as `resources`, unless the list is empty. In the same way, a subclass of `AuthCodeGrant` that builds its own authorization code has to add `$this->getAuthorizedResources($authorizationRequest)`. Otherwise a `LogicException` is thrown.
* If you override `issueAccessToken()` in a grant, it is called for tokens with resources too. Call the parent method or keep the resources on the token that you return, otherwise a `LogicException` is thrown. That happens after your method has stored the token and, on a refresh, after the old tokens were revoked.
* A custom `AuthorizationRequestInterface` implementation has to implement `ResourceIndicatorAwareInterface`.
