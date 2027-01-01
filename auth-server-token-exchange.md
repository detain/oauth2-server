---
layout: default
title: Token exchange grant
permalink: /authorization-server/token-exchange-grant/
---

# Token exchange grant

_This page describes the unreleased version of this fork._

With [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) a client exchanges a token that it has for another one. The usual case is an API that receives an access token and has to call a second API for the same user. It should not pass the token on. It exchanges it for one that is meant for the second API, has fewer scopes and tells who is acting for the user.

**Nothing can be exchanged by default.** You choose which types of tokens are accepted, and a policy that you write decides about every single exchange.

## Setup

### The policy

In this example the client `orders-api` may exchange tokens that the client `web-shop` got for the orders API, to call the stock API with the scope `stock:read`. Everything else is refused:

~~~ php
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenExchangePolicyInterface;
use League\OAuth2\Server\TokenExchange\TokenExchangeRequest;

class TokenExchangePolicy implements TokenExchangePolicyInterface
{
    public function authorize(TokenExchangeRequest $request): ?TokenExchangeApproval
    {
        $stockApi = 'https://stock.example.com';

        if (
            $request->getClient()->getIdentifier() !== 'orders-api'
            || $request->getSubjectToken()->getClientIdentifier() !== 'web-shop'
            || $request->getSubjectToken()->getResources() !== ['https://orders.example.com'] // the API of this client
            || $request->getActorToken() !== null
            || $request->getResources() !== [$stockApi]
            || $request->getAudiences() !== []
        ) {
            return null; // refuse
        }

        return TokenExchangeApproval::delegation()
            ->withResources([$stockApi])
            ->withScopeLimit(['stock:read'])
            ->withMaxLifetime(new \DateInterval('PT5M'));
    }
}
~~~

Write a policy as a list of what is allowed, and return `null` at the end. At least check **who** exchanges the token (`getClient()`), **whose** token it is (`getSubjectToken()`), that it **was meant for** the client that exchanges it (`getSubjectToken()->getResources()`), and **where** the new token can be used (`getResources()` and `getAudiences()`). A policy that approves everything lets every client turn any token into one for any API. The new token can be exchanged again, so also think about chains.

`null` results in an `invalid_request` error. To send another one, throw an `OAuthServerException`, for example `OAuthServerException::invalidTarget()`.

### The access token entity

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\DelegatedTokenInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\DelegatedTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\ResourceRestrictedTokenTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class AccessTokenEntity implements AccessTokenEntityInterface, DelegatedTokenInterface, ResourceRestrictedTokenInterface
{
    use AccessTokenTrait;
    use DelegatedTokenTrait;
    use EntityTrait;
    use ResourceRestrictedTokenTrait;
    use TokenEntityTrait;
}
~~~

`DelegatedTokenInterface` is needed for delegation, and `ResourceRestrictedTokenInterface` for tokens that are restricted to [resources](/authorization-server/resource-indicators/). If subject tokens have a `may_act` claim, also add `MayActTokenInterface` and `MayActTokenTrait`: the new token keeps the claim, and the request fails without them. All of them work with [JWT profile access tokens](/authorization-server/jwt-access-tokens/).

### The grant

~~~ php
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\TokenType;

$grant = new TokenExchangeGrant(new TokenExchangePolicy());

// Accept access tokens of this authorization server
$grant->enableSubjectTokenType(
    TokenType::ACCESS_TOKEN,
    new IssuedAccessTokenValidator($accessTokenRepository, 'file:///path/to/public.key')
);

$server->enableGrantType($grant, new \DateInterval('PT10M'));
~~~

`IssuedAccessTokenValidator` accepts the default access tokens and JWT profile access tokens, and refuses expired and revoked ones.

**Use one key pair per issuer.** The validator takes every access token that was signed with the key for one of this server. If several issuers share a key pair, for example the tenants of an installation, their tokens can be exchanged for each other, and the same user identifier can stand for different people. With [JWT profile access tokens](/authorization-server/jwt-access-tokens/) you can at least set the expected issuer. Tokens of another issuer or without one are then refused:

~~~ php
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;

$validator = new IssuedAccessTokenValidator(
    $accessTokenRepository,
    'file:///path/to/public.key',
    issuer: 'https://as.example.com'
);
~~~

## The request

The client sends a POST request to the token endpoint, with its credentials and these parameters:

* `grant_type` with the value `urn:ietf:params:oauth:grant-type:token-exchange`
* `subject_token` with the token to exchange
* `subject_token_type` with the value `urn:ietf:params:oauth:token-type:access_token`
* `resource` with the URI of the API that the new token is for, or `audience` with a name that only your policy knows
* `scope` is optional. Without it the scopes of the subject token are requested
* `actor_token` and `actor_token_type` are optional, see below

~~~ json
{
  "access_token": "eyJ...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "stock:read"
}
~~~

There is never a refresh token. The client exchanges the subject token again instead.

## What an approval allows

Without further calls, the new token gets nothing that the subject token does not have. A request that needs more fails, until you call the method for it:

| The request or the policy wants | Without further calls | To allow it |
| --- | --- | --- |
| A scope that the subject token lacks | `invalid_scope` | `withScopesBeyondSubjectToken()` |
| A token that outlives the subject token | The lifetime is shortened | `withLifetimeBeyondSubjectToken()` |
| A `resource` that a restricted subject token is not valid for | `invalid_target` | `withResources()` |
| An `audience` | `invalid_target` | `withResources()` |
| No restriction, although the request or the subject token has one | The restriction is kept | `withoutResourceRestriction()` |
| A subject or actor token that is bound to a key, without a proof | `invalid_request` | `withSenderConstrainedTokensAccepted()` |
| A token that another client got for itself (client credentials) | `invalid_request` | `withClientAsSubject()` |

* **A subject token without any resource restriction can be exchanged for any `resource`.** So always check `getResources()` in the policy.
* `withScopeLimit()` and `withMaxLifetime()` restrict the new token further.
* **With `withLifetimeBeyondSubjectToken()`, a client can keep its access forever** by exchanging each new token again. Only use it if the policy does not accept the new token as a subject token.
* If the user of the subject token has the same identifier as the client that makes the request, it is refused with `invalid_request`.
* Think twice before you call `withClientAsSubject()`. The identifier of the other client becomes the **user** of the new token. If a user has the same identifier, the token gives access to that account.
* A token that is bound to a [DPoP](/authorization-server/dpop/) key can be exchanged if the request has a proof made with that key. The new token is then bound to the key too. `withSenderConstrainedTokensAccepted()` skips this, so that somebody with a stolen token gets one that works without the key.

## Delegation and impersonation

* `TokenExchangeApproval::delegation()` keeps visible who acts for the user. The new token has an `act` claim, such as `"act": {"sub": "orders-api", "client_id": "orders-api"}`. Earlier actors are nested in it. The chain can have 5 actors, see `setMaxActorChainLength()`.
* `TokenExchangeApproval::impersonation()` does not add an actor. An API can't tell the new token from one that the user's own client got. Actors that are already in the subject token are kept.

Use delegation unless you have a reason not to.

The resource server has the `act` claim as an array in the request attribute `oauth_actor`. Only the outermost actor matters for access control, the nested ones are for information.

By default the actor is the client that makes the request. If another party acts, the client can send its token as `actor_token`. Accept a type of token for this with `enableActorTokenType()`, and check `getActorToken()` in the policy. If the subject token has a `may_act` claim, the actor has to match it.

To issue tokens with that claim, extend the grant that issues them, and call `setMayAct()` in `prepareAccessToken()`:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Grant\AuthCodeGrant;

class MayActAuthCodeGrant extends AuthCodeGrant
{
    protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
    {
        parent::prepareAccessToken($accessToken);

        // Only orders-api may act for the users of web-shop
        if ($accessToken instanceof MayActTokenInterface && $accessToken->getClient()->getIdentifier() === 'web-shop') {
            $accessToken->setMayAct(['client_id' => 'orders-api']);
        }
    }
}
~~~

Don't set the claim in `getNewToken()` of the repository. That is also called for the exchange itself, which fails if the new token has a claim that the subject token does not have.

**The claim is kept when the token is refreshed.** You don't have to do anything for that, but note:

* To change the claim at a refresh, extend `RefreshTokenGrant` in the same way. Call the parent method first, which sets the old claim. What you set after that is used from then on. With `setMayAct([])`, nobody can exchange the new token.
* Refresh tokens from before you added the claim don't have it, and a refresh doesn't add it. Set it in `RefreshTokenGrant` too, or revoke these refresh tokens.
* If you remove `MayActTokenInterface` from your access token entity, refresh tokens that have the claim fail with a `LogicException`. The old tokens stay valid.
* A subclass of `BearerTokenResponse` that builds its own refresh token payload has to add `...$this->getRefreshTokenMayAct()`. Otherwise there is a `LogicException` too.

## Tokens of other issuers

To accept other tokens, such as ID tokens or JWTs of a partner, implement `League\OAuth2\Server\TokenExchange\TokenValidatorInterface` and enable it for its token type. `validateToken()` has to check everything about the token: signature, issuer, validity period, revocation, its type, **and that it names your authorization server as the audience**. Otherwise somebody can use a token that a user gave to another application.

The subject of the returned `ValidatedToken` has to be a user identifier of your server. Map the identifiers of the other issuer, don't take them over.

## Logging and revocation

The grant emits [`access_token.issued`](/authorization-server/events/) with a `League\OAuth2\Server\TokenExchange\TokenExchangedEvent`. Its `getTokenExchangeRequest()` has the client, the subject token and the actor token. Use it for an audit log.

**The library does not revoke the new token when the subject token is revoked.** If you need that, store the identifier of the subject token, `getTokenExchangeRequest()->getSubjectToken()->getIdentifier()`, with the new token. When you revoke a token, also revoke those that came from it, and those that came from them.

## What can go wrong

* Public clients get `unauthorized_client`. `allowPublicClients()` changes that, but then anyone with a stolen token can exchange it.
* If the entity lacks an interface that the approval needs, the client gets a `server_error` without details. The previous exception says what is missing.
* `BearerTokenValidator` only checks the resources of a token if you call [`setResourceIdentifiers()`](/resource-server/securing-your-api/#accept-only-tokens-for-this-api). Without that, a token for the stock API works everywhere.
* If you use a [listener for resources](/authorization-server/resource-indicators/), it is also called here, after the policy.
* A custom response type has to implement `IssuedTokenTypeAwareInterface`. A subclass of `BearerTokenResponse` that builds its own response has to add `$this->getIssuedTokenType()` as `issued_token_type`, unless it is `null`.
* If you extend the grant and override `issueAccessToken()` without calling the parent method, call `prepareAccessToken()` before you store the token. It sets the lifetime, the actor and the resources. Otherwise the client gets an error, but the token is stored without these limits.
* Requests with a body of more than 256 KiB get the status 413.
* Only access tokens can be requested. Any other `requested_token_type` is refused.
