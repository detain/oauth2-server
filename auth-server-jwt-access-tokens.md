---
layout: default
title: JWT profile access tokens
permalink: /authorization-server/jwt-access-tokens/
---

# JWT profile access tokens

_This page describes the unreleased version of this fork._

The default access tokens of this library are JWTs, but they use a format of their own: `aud` is the client identifier, there is no issuer and the scopes are a list in `scopes`. [RFC 9068](https://tools.ietf.org/html/rfc9068) defines a standard format that other resource servers understand too. It tells who issued the token and which API it is for, and it keeps other JWTs, such as ID tokens, from being used as access tokens.

The standard format is opt-in. **Switch the authorization server and all resource servers together**, because each validator rejects the tokens of the other format.

## Issuing the tokens

Use `JwtProfileAccessTokenTrait` instead of `AccessTokenTrait`:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\SelfCheckingAccessTokenInterface;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\JwtProfileAccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\ResourceRestrictedTokenTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class AccessTokenEntity implements AccessTokenEntityInterface, ResourceRestrictedTokenInterface, SelfCheckingAccessTokenInterface
{
    use EntityTrait;
    use JwtProfileAccessTokenTrait;
    use ResourceRestrictedTokenTrait;
    use TokenEntityTrait;
}
~~~

`ResourceRestrictedTokenInterface` is only needed if clients send the `resource` parameter, see [Resource indicators](/authorization-server/resource-indicators/). The requested resources then become the `aud` claim. **So also add a [listener that checks them](/authorization-server/resource-indicators/#2-decide-which-resources-are-allowed).** Without it, every client can get a token for any API that trusts the issuer.

`SelfCheckingAccessTokenInterface` has no trait of its own, `JwtProfileAccessTokenTrait` has its method. With it, a token that can't be issued is noticed before a code is used up or old tokens are revoked. **Without it, the error only comes when the response is created**, and a client that refreshes its tokens has lost them by then.

Set the issuer and the default audience in your [access token repository](/access-token-repository-interface/):

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;

public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, string|null $userIdentifier = null): AccessTokenEntityInterface
{
    $accessToken = new AccessTokenEntity();
    $accessToken->setIssuer('https://as.example.com');
    $accessToken->setDefaultAudience('https://api.example.com/v1');
    $accessToken->setClient($clientEntity);

    foreach ($scopes as $scope) {
        $accessToken->addScope($scope);
    }

    if ($userIdentifier !== null) {
        $accessToken->setUserIdentifier($userIdentifier);
    }

    return $accessToken;
}
~~~

* `setIssuer(string $issuer)` - required. Use the same issuer as in the [server metadata](/authorization-server/metadata/)
* `setDefaultAudience(string ...$audience)` - the API(s) a token is for if the client did not ask for a resource. Required, unless every token is bound to a resource. It does not limit the client: if the entity supports resources, those that the client asks for replace it
* `setKeyId(?string $keyId)` - optional, adds a `kid` header

If the issuer or the audience is missing, a `LogicException` is thrown. The client identifier is never used as the audience.

The payload of an issued token looks like this, and the header has `"typ": "at+jwt"`:

~~~ json
{
  "iss": "https://as.example.com",
  "aud": "https://api.example.com/v1",
  "sub": "user-1",
  "jti": "3f0a...",
  "iat": 1798761600,
  "exp": 1798765200,
  "client_id": "client-1",
  "scope": "files:read files:write"
}
~~~

`aud` is a list if there is more than one audience. Every resource server in that list accepts the token.

### Changing the claims

You can override these methods in your entity:

* `getExtraClaims(): array` (protected) - add claims such as `roles`. Claims that the library sets itself are refused with a `LogicException`: the registered JWT claims, `client_id`, `scope` and `act`, and also `cnf`, `may_act`, `acr` and `auth_time` if the token has them. The method may be called more than once for a token
* `getAudience(): array` (public) - choose the audience yourself, by the client and the scopes of the token. The request is not known here. If the token has resources (`getResources()`), only return these or some of them. Anything else is refused with a `LogicException`
* `getSubjectIdentifier(): string` (protected) - change `sub`. By default it is the user identifier, or the client identifier if there is no user

Make sure that a client identifier can never be equal to a user identifier. A resource server can't tell them apart by `sub`.

### Signing key

The tokens are signed with RS256 or ES256, ES384 or ES512, depending on your [key](/installation/#which-keys-are-supported). RFC 9068 requires every resource server to support RS256 only. Before you use an EC key, check that all of yours can verify its signatures.

## Validating the tokens

Pass a `JwtProfileTokenValidator` as the third argument of the resource server:

~~~ php
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\ResourceServer;

$server = new ResourceServer(
    $accessTokenRepository,
    $publicKeyPath,
    new JwtProfileTokenValidator(
        $accessTokenRepository,
        $publicKeyPath,
        'https://as.example.com',     // the issuer to accept
        'https://api.example.com/v1', // the identifier of this resource server
        new \DateInterval('PT30S')    // optional tolerance for clock differences
    )
);
~~~

The validator uses the public key that you give it here, not the one of the `ResourceServer`. It checks the token type, the signature, `iss`, `aud`, the dates, the required claims and whether the token has been revoked. A token that fails is rejected with `invalid_token`.

The request gets the same attributes as [before](/resource-server/securing-your-api/), plus `oauth_audience` with the audience as an array. Claims from `getExtraClaims()` are not added to the request.

## What can go wrong

* The issuer and the resource identifier are compared as exact strings, including a trailing slash.
* `BearerTokenValidator` rejects these tokens with the hint "Access token must be validated with JwtProfileTokenValidator". You have not set the validator then.
* Tokens in the old format are rejected by `JwtProfileTokenValidator`. Clients have to refresh them after the switch.
* The library does not publish your public key as a JWKS document, and the validator knows one key and ignores `kid`.
