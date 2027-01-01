---
layout: default
title: Pushed authorization requests
permalink: /authorization-server/pushed-authorization-requests/
---

# Pushed authorization requests

_This page describes the unreleased version of this fork._

Normally the parameters of an authorization request travel through the browser, where the user or malware can read and change them. With [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126) the client first sends them to the authorization server itself, and gets a `request_uri` for them. The browser then only carries `client_id` and `request_uri`. Confidential clients are authenticated before the user sees a page, and the size of the request is no longer limited by the length of a URL.

## Storing the requests

Implement `PushedAuthorizationRequestRepositoryInterface`. The payload is an opaque ASCII string of less than 64 KiB that you store and return as it is:

~~~ php
use League\OAuth2\Server\Repositories\PushedAuthorizationRequestRepositoryInterface;

class PushedAuthorizationRequestRepository implements PushedAuthorizationRequestRepositoryInterface
{
    public function __construct(private \PDO $pdo)
    {
    }

    public function persistPushedAuthorizationRequest(string $reference, string $payload, \DateTimeImmutable $keepUntil): void
    {
        $this->pdo
            ->prepare('INSERT INTO pushed_authorization_requests (reference, payload, keep_until) VALUES (?, ?, ?)')
            ->execute([$reference, $payload, $keepUntil->getTimestamp()]);
    }

    public function getPushedAuthorizationRequest(string $reference): ?string
    {
        $statement = $this->pdo->prepare('SELECT payload FROM pushed_authorization_requests WHERE reference = ?');
        $statement->execute([$reference]);

        return $statement->fetchColumn() ?: null;
    }

    public function claimPushedAuthorizationRequest(string $reference): bool
    {
        $statement = $this->pdo->prepare('DELETE FROM pushed_authorization_requests WHERE reference = ?');
        $statement->execute([$reference]);

        return $statement->rowCount() === 1;
    }
}
~~~

* `getPushedAuthorizationRequest()` must not use up the request. It is called each time the authorization page is loaded, and once more before the request is claimed.
* `claimPushedAuthorizationRequest()` has to be a single atomic statement that returns `true` for one caller only. Don't check the expiry there, the library has done that.
* Delete rows after `keep_until`. The library refuses them from then on, but it does not delete them.

## Setup

~~~ php
$server->enablePushedAuthorizationRequests(
    $pushedRequestRepository,
    new \DateInterval('PT5M') // lifetime of the request URI, 5 minutes is the default
);
~~~

Then add the endpoint:

~~~ php
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

$app->post('/par', function (ServerRequestInterface $request, ResponseInterface $response) use ($server) {

    try {

        return $server->respondToPushedAuthorizationRequest($request, $response);

    } catch (\League\OAuth2\Server\Exception\OAuthServerException $exception) {

        return $exception->generateHttpResponse($response);

    }
});
~~~

The client sends the parameters of the authorization request in the body of a POST request, and authenticates as it does at the [token endpoint](/authorization-server/client-authentication/). Public clients only send their `client_id`. `validateClient()` of your client repository is called with the grant type `authorization_code` or `implicit`. The response has the status 201:

~~~ json
{
  "request_uri": "urn:ietf:params:oauth:request_uri:6f0c...",
  "expires_in": 300
}
~~~

The authorization endpoint does not change. `validateAuthorizationRequest()` and `completeAuthorizationRequest()` handle both kinds of requests, for the authorization code and the implicit grant.

Publish the endpoint in the [server metadata](/authorization-server/metadata/) with `setPushedAuthorizationRequestEndpoint('https://as.example.com/par')`.

## How long a request URI can be used

* **Until it expires, the authorization page can be loaded any number of times.** Users reload pages, and link scanners open them in advance.
* **It is used up by `completeAuthorizationRequest()`**, whether the user approved or denied. Of two browser tabs, only one gets a code. The other one gets an `invalid_request_uri` error. A missing user, a missing [authentication context](/authorization-server/step-up-authentication/) or a grant that is not enabled is noticed before that, with a `LogicException`. If something else fails afterwards, the client has to push a new request.
* `validateAuthorizationRequest()` refuses an expired request URI. A user who opened the page in time has one hour more to log in and decide, as long as you keep the `AuthorizationRequest` object in the session. After that, `completeAuthorizationRequest()` refuses it with `invalid_request_uri` too. If you call `validateAuthorizationRequest()` again after the login, the lifetime has to cover the login.

## Other parameters

The pushed parameters replace the query of the authorization request. Whatever else is in the URL is ignored. If your application reads parameters that the library does not know, such as `login_hint`, read the pushed ones:

~~~ php
$parameters = $server->resolvePushedAuthorizationRequest($request)->getQueryParams();
~~~

Without a `request_uri` the method returns the request unchanged.

## Requiring it

`$server->requirePushedAuthorizationRequests()` refuses every authorization request that was not pushed, with `invalid_request`. The server metadata announces it.

To require it from some clients only, implement `League\OAuth2\Server\Entities\PushedAuthorizationRequestClientInterface` on the client entity and return `true` from `requiresPushedAuthorizationRequests()`. Such a client is refused even if the server does not accept pushed requests at all. A custom grant that does not set the client on its authorization request has to check this itself.

## What can go wrong

* A request URI that is unknown, expired, already used or issued to another client gives `invalid_request_uri`. The error is always the same, and the user is not redirected.
* Errors of the push endpoint are always JSON, never a redirect. An unregistered redirect URI gives `invalid_request`.
* Redirect URIs have to be registered as usual. Request objects (the `request` parameter) are not supported.
* A request can have 32 KiB and 200 parameters. Larger ones get the status 413, and methods other than POST get 405.
* Anyone who knows the identifier of a public client can store requests of up to 64 KiB each. [Limit the rate](/security-hardening/#rate-limiting) of the endpoint.
* Only `resource` may be repeated. Any other repeated parameter is refused with `invalid_request`. This needs the raw body: if it is not seekable or has no `application/x-www-form-urlencoded` content type, only the last value is known.
* A custom `AuthorizationRequestInterface` implementation has to implement `PushedAuthorizationRequestAwareInterface`. A custom grant that does not extend `AbstractAuthorizeGrant` has to implement `PushedAuthorizationRequestGrantInterface`.
