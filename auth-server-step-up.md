---
layout: default
title: Step-up authentication
permalink: /authorization-server/step-up-authentication/
---

# Step-up authentication

_This page describes the unreleased version of this fork._

Sometimes a valid token is not enough: for a payment the user must have used a second factor, or must have logged in within the last five minutes. [RFC 9470](https://www.rfc-editor.org/rfc/rfc9470) defines how this works:

1. The resource server rejects the request and says what it needs.
2. The client sends the user to the authorization server with `acr_values` and `max_age`.
3. The new access token says how (`acr`) and when (`auth_time`) the user logged in.

An `acr` is the name of a way to log in. You choose the names, for example `urn:example:mfa`.

## Resource server

Call `requireAuthentication()` with the request that `validateAuthenticatedRequest()` returned:

~~~ php
// One of these acr values, and a login in the last 5 minutes
$resourceServer->requireAuthentication(
    $request,
    acrValues: ['urn:example:mfa', 'urn:example:hardware'],
    maxAge: 300
);
~~~

If the token does not meet this, an `OAuthServerException` is thrown with this response:

~~~ http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="The authentication of the user does not meet the requirements of the protected resource.", acr_values="urn:example:mfa urn:example:hardware", max_age="300"
~~~

* Both arguments are optional, but at least one is needed.
* **List every `acr` that is good enough.** They are compared as strings. The library does not know that one is stronger than another.
* A token without `acr` or `auth_time` does not meet a requirement for it.
* The values are also available as the request attributes `oauth_acr` and `oauth_auth_time`.
* Pass `leeway` (in seconds) if the clocks of your servers differ.
* If you use the PSR-15 middleware, the exception has to become a response in your handler, see [Securing your API](/resource-server/securing-your-api/#errors-in-your-handlers).

## Authorization server

The access token entity has to carry the values. `AccessTokenTrait` and `JwtProfileAccessTokenTrait` add them as claims:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\AuthenticationContextAwareTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class AccessTokenEntity implements AccessTokenEntityInterface, AuthenticationContextAwareInterface
{
    use AccessTokenTrait;
    use AuthenticationContextAwareTrait;
    use EntityTrait;
    use TokenEntityTrait;
}
~~~

Enable it on the authorization code grant:

~~~ php
$authCodeGrant->enableStepUpAuthentication();
~~~

Without this call, `acr_values` and `max_age` are ignored.

On the consent page of the [example](/authorization-server/auth-code-grant/#the-authorization-endpoint), before you show the form, compare what the client asks for with how the user is logged in:

~~~ php
use League\OAuth2\Server\AuthenticationContext;

// $authRequest is the pending request from the session, which stays there while the user logs in
// $session is your own code. Null if the user is not logged in
$context = $session->isLoggedIn()
    ? new AuthenticationContext(acr: $session->getAcr(), authTime: $session->getAuthenticatedAt())
    : null;

// Null if the client has no requirements
$requirements = $authRequest->getAuthenticationRequirements();

if ($context === null || $requirements?->isMetBy($context) === false) {
    // Let the user log in (again), and then repeat this check.
    // $requirements?->getAcrValues() has the acceptable values, the preferred one first.
    return $session->redirectToLogin($requirements);
}

$authRequest->setAuthenticationContext($context);
~~~

After that, show the form, and complete the request as usual.

* **Report what really happened.** `authTime` is when the user last entered credentials, not when a session was resumed or consent was given.
* **Always report both `acr` and `authTime`** if you know them, whatever the client asked for. A resource server can't check a value that is missing.
* Call `setAuthenticationContext()` for every request, also if the client has no requirements. Then all tokens have the values, and a resource server does not have to ask for a login that just took place.
* A refreshed access token keeps the original values. Refreshing does not make a login look newer.

### If the user can't meet the requirements

If, for example, the user has no second factor, report what was reached and complete the request:

~~~ php
use League\OAuth2\Server\AuthenticationContext;

$authRequest->setAuthenticationContext(new AuthenticationContext()); // nothing was reached

$server->completeAuthorizationRequest($authRequest, $response);
~~~

This throws an `OAuthServerException` that sends the user back to the client with the error `unmet_authentication_requirements`. It always happens if the reported authentication does not meet the requirements, also if the user approved.

## Metadata

Tell clients that the server supports the parameters with `setAcrValuesSupported(['urn:example:mfa'])` on the [server metadata](/authorization-server/metadata/). It is not derived from the grant.

## What can go wrong

* The age is measured from when the authorization request arrived, so the time that the user needs for the login does not count. `max_age=0` asks for a login after this request. If you validate the request again after the login instead of keeping `$authRequest` in the session, the measurement starts again and `max_age=0` can never be met.
* If the client has requirements and the request is approved without `setAuthenticationContext()`, a `LogicException` is thrown. The same happens if you call it without `enableStepUpAuthentication()`, or if the access token entity does not implement `AuthenticationContextAwareInterface`.
* Don't set the context in `getNewToken()` of the repository. If the token has another one than the request, a `LogicException` is thrown.
* An `authTime` more than 60 seconds in the future causes a `LogicException` too.
* The parameters pass through the browser, where they can be removed. The token then truthfully says how the user logged in, and the resource server rejects it. The check in the resource server is the one that counts.
* Tokens of the device code, password and client credentials grants have neither value. Only the authorization code and implicit grants support this.
* A subclass of `BearerTokenResponse` that builds its own refresh token payload has to add `...$this->getRefreshTokenAuthenticationContext()`. Otherwise a `LogicException` is thrown.
* A grant that overrides `completeAuthorizationRequest()` has to check and keep the authentication too, or a `LogicException` is thrown. See [Custom grants](/authorization-server/custom-grants/#subclasses-of-the-existing-grants).
