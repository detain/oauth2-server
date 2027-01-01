---
layout: default
title: Authorization server events
permalink: /authorization-server/events/
---

# Authorization server events

During the lifecycle of a request passing through the authorization server a number of events may be emitted.

You can subscribe to these events by attaching listeners to the authorization server.

To access the emitter call this method:

~~~ php
$server->getEmitter(); // returns instance of \League\OAuth2\Server\EventEmitting\EventEmitter
~~~

The event names are also available as constants of `\League\OAuth2\Server\RequestEvent`, which is the class of all events that are not described otherwise. Listeners run before the response is sent, and an exception in a listener is not caught by the library.

The [token server](/authorization-server/token-revocation-and-introspection/) has an emitter of its own. To use the same listeners, call `$tokenServer->setEmitter($server->getEmitter())`.

_The `resources.resolving` and `reused` events and the token server are in the unreleased version of this fork._

## client.authentication.failed

~~~ php
$server->getEmitter()->addListener(
    'client.authentication.failed',
    function (\League\OAuth2\Server\RequestEvent $event) {
        // do something
    }
);
~~~

This event is emitted when a client fails to authenticate. In the unreleased version of this fork that includes a confidential client that sends no secret, and a [client assertion](/authorization-server/client-authentication/#private_key_jwt) that is not accepted. Use it to slow down repeated attempts per client and address. Don't ban a client for it: anyone who knows its identifier can cause this event, also with a wrong redirect URI at the authorization endpoint.

You can retrieve the request object that was used by calling `getRequest()` on the event object passed into your callable.

## user.authentication.failed

~~~ php
$server->getEmitter()->addListener(
    'user.authentication.failed',
    function (\League\OAuth2\Server\RequestEvent $event) {
        // do something
    }
);
~~~

This event is emitted when a user fails to authenticate. Use it to slow down repeated attempts per user and address. Don't lock the user out completely, because anyone who knows the user name can cause this event.

You can retrieve the request object that was used by calling `getRequest()` on the event object passed into your callable.

## refresh_token.client.failed

This event is emitted when a client presents a refresh token that was issued to another client. The constant is `RequestEvent::REFRESH_TOKEN_CLIENT_FAILED`.

## access_token.issued

~~~ php
$server->getEmitter()->addListener(
    'access_token.issued',
    function (\League\OAuth2\Server\RequestAccessTokenEvent $event) {
        $accessToken = $event->getAccessToken();
    }
);
~~~

This event is emitted when an access token has been issued and stored. The implicit grant does not emit it.

The [token exchange grant](/authorization-server/token-exchange-grant/#logging-and-revocation) emits it with a `\League\OAuth2\Server\TokenExchange\TokenExchangedEvent`, which also has the tokens that were exchanged.

## refresh_token.issued

~~~ php
$server->getEmitter()->addListener(
    'refresh_token.issued',
    function (\League\OAuth2\Server\RequestRefreshTokenEvent $event) {
        $refreshToken = $event->getRefreshToken();
    }
);
~~~

This event is emitted when a refresh token has been issued and stored.

## access_token.resources.resolving

~~~ php
$server->getEmitter()->addListener(
    'access_token.resources.resolving',
    function (\League\OAuth2\Server\RequestAccessTokenResourcesEvent $event) {
        if (array_diff($event->getResources(), ['https://api.example.com/v1']) !== []) {
            $event->denyRequest('Unknown resource');
        }
    }
);
~~~

This event is emitted before an access token is issued, also if the client did not request a resource. Use it to restrict, default or refuse the requested resources. See [Resource indicators](/authorization-server/resource-indicators/) for all methods of the event.

## authorization.resources.resolving

The same event for the authorization request of the authorization code grant, with the same class. It is emitted before the user is asked for approval.

## auth_code.reused

~~~ php
$server->getEmitter()->addListener(
    'auth_code.reused',
    function (\League\OAuth2\Server\RequestAuthCodeReusedEvent $event) {
        // revoke the tokens that were issued for $event->getAuthCodeId()
    }
);
~~~

This event is emitted when an authorization code that was already used or revoked is presented with the right client, redirect URI and code verifier. It has the methods `getAuthCodeId()`, `getClientId()` and `getUserId()`.

## refresh_token.reused

~~~ php
$server->getEmitter()->addListener(
    'refresh_token.reused',
    function (\League\OAuth2\Server\RequestRefreshTokenReusedEvent $event) {
        // revoke the tokens that came from the same authorization
    }
);
~~~

This event is emitted when a client presents one of its refresh tokens that was already used or revoked. It has the methods `getRefreshTokenId()`, `getAccessTokenId()`, `getClientId()` and `getUserId()`.

For both events, the code or token may have been stolen. See [Security hardening](/security-hardening/#reuse-events) for what a listener should do.
