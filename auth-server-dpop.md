---
layout: default
title: DPoP
permalink: /authorization-server/dpop/
---

# DPoP

_This page describes the unreleased version of this fork._

Anyone who gets hold of a Bearer token can use it. With DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) the client has a key pair and signs a small JWT, the proof, for every request. Its tokens are bound to that key and are useless without it. This helps public clients most, because nothing else protects their refresh tokens if they are stolen.

The authorization server and the resource server are enabled separately. Requests without a proof still get Bearer tokens, unless you [require DPoP](#requiring-dpop).

## Remembering used proofs

A proof may only be used once. Implement `DPoPProofRepositoryInterface`, which has one method. It stores the identifier of a proof and returns whether this call was the first one to do so:

~~~ php
use League\OAuth2\Server\Repositories\DPoPProofRepositoryInterface;

class DPoPProofRepository implements DPoPProofRepositoryInterface
{
    public function __construct(private \PDO $pdo)
    {
    }

    public function claimProof(string $proofId, \DateTimeImmutable $expiresAt): bool
    {
        try {
            // "id" is the primary key of the table
            $this->pdo
                ->prepare('INSERT INTO dpop_proofs (id, expires_at) VALUES (?, ?)')
                ->execute([$proofId, $expiresAt->getTimestamp()]);
        } catch (\PDOException $exception) {
            // Integrity constraint violation: the proof has been used before
            if (str_starts_with((string) $exception->getCode(), '23')) {
                return false;
            }

            throw $exception;
        }

        return true;
    }
}
~~~

* It has to be one atomic operation, not a `SELECT` followed by an `INSERT`. In Redis it is `SET dpop:<id> 1 NX EXAT <timestamp>`.
* All servers behind the same URI have to share the storage.
* If the storage is not available, throw an exception. Returning `true` would allow replays.
* The identifier is a hash of 43 characters. Upper and lower case are different, so use a binary collation.
* Rows can be deleted after `$expiresAt`, but not earlier. That is a minute after the proof gets too old, so the clock of the storage may be ahead by up to a minute. Don't use a cache that evicts entries when it is full.

## Authorization server

The access token entity has to carry the key:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\DPoPBoundTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class AccessTokenEntity implements AccessTokenEntityInterface, DPoPBoundTokenInterface
{
    use AccessTokenTrait;
    use DPoPBoundTokenTrait;
    use EntityTrait;
    use TokenEntityTrait;
}
~~~

Then enable it, before or after you enable the grants:

~~~ php
use League\OAuth2\Server\DPoP\DPoPProofValidator;

$server->enableDPoP(new DPoPProofValidator($proofRepository, 'https://as.example.com'));
~~~

A token request with a `DPoP` header now gets a response with `"token_type": "DPoP"`, and the access token has the claim `"cnf": {"jkt": "..."}` with the thumbprint of the key. This works for all grants that use the token endpoint.

What is bound to the key:

* **Access tokens**, always.
* **Refresh tokens of public clients.** Those of confidential clients are not, because the client has to authenticate anyway and may change its key.
* **Authorization codes**, if the client sends the thumbprint as `dpop_jkt` in the authorization request, or a proof with a [pushed authorization request](/authorization-server/pushed-authorization-requests/).

The [server metadata](/authorization-server/metadata/) announces the accepted algorithms.

## Resource server

~~~ php
use League\OAuth2\Server\DPoP\DPoPChallenge;
use League\OAuth2\Server\DPoP\DPoPProofValidator;

// $resourceServer is the ResourceServer
$resourceServer->enableDPoP(
    new DPoPProofValidator($proofRepository, 'https://api.example.com'),
    new DPoPChallenge(realm: 'api') // optional
);
~~~

`validateAuthenticatedRequest()` and the middleware then also accept `Authorization: DPoP <token>` together with a `DPoP` header. For such a request the thumbprint is in the request attribute `oauth_dpop_jkt`. Bearer tokens without a key still work.

A rejected request gets a challenge:

~~~ http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: DPoP realm="api", error="invalid_dpop_proof", error_description="The DPoP proof is missing or invalid.", algs="ES256"
~~~

If you check scopes or the [authentication of the user](/authorization-server/step-up-authentication/) afterwards, pass the validated request, so that the error has the right challenge too: `$resourceServer->insufficientScope(['files:write'], request: $request)`.

**A resource server without DPoP rejects bound tokens.** So enable it on your resource servers first, and on the authorization server last.

## The public base URI

A proof is made for one URL, in its `htu` claim. The second argument of `DPoPProofValidator` is the scheme and host that clients use to reach this server. The path of the request is added to it. Include a path only if a proxy removes it from the request, for example `https://example.com/auth`.

With `null` the URI of the request is used. Only do that if nothing but your own host names can get there. If the URI comes from an unchecked `Host` or `X-Forwarded-Host` header, somebody can replay proofs that a client made for another server.

## The other options

~~~ php
new \League\OAuth2\Server\DPoP\DPoPProofValidator(
    $proofRepository,
    'https://as.example.com',
    algorithms: ['ES256', 'RS256'],
    nonceRepository: $nonceRepository,
    maxAge: 300, // how many seconds after its creation a proof is accepted
    leeway: 60, // how many seconds the clock of a client may be ahead
    clock: $clock // instance of \Psr\Clock\ClockInterface
);
~~~

* `ES256` is the only algorithm by default. `ES384`, `ES512`, `RS256`, `RS384` and `RS512` can be added. PS256 and EdDSA are not supported.
* The age of a proof is compared with the system time if you don't pass a clock. A clock that you set on a grant is not used here.

### Nonces

Somebody who can use the key of a client for a moment could sign proofs for later. To prevent that, require a nonce of the server in every proof with a `DPoPNonceRepositoryInterface`. Nonces may be used more than once, so you don't have to store them:

~~~ php
use League\OAuth2\Server\Repositories\DPoPNonceRepositoryInterface;

class DPoPNonceRepository implements DPoPNonceRepositoryInterface
{
    private const LIFETIME = 300;

    public function __construct(#[\SensitiveParameter] private string $secret)
    {
    }

    public function getNonce(): string
    {
        return $this->createNonce(intdiv(time(), self::LIFETIME));
    }

    public function isNonceValid(string $nonce): bool
    {
        $period = intdiv(time(), self::LIFETIME);

        // The current and the previous one
        return hash_equals($this->createNonce($period), $nonce)
            || hash_equals($this->createNonce($period - 1), $nonce);
    }

    private function createNonce(int $period): string
    {
        return hash_hmac('sha256', (string) $period, $this->secret);
    }
}
~~~

Use a random secret, and a different one for the authorization server and for each resource server. A client without a valid nonce gets the error `use_dpop_nonce` with a `DPoP-Nonce` header and tries again, so the first request of each client fails. The token endpoint sends a new nonce along with its responses. For the responses of your API you can add the header yourself, with the value of `getNonce()` of the validator.

## Requiring DPoP

* `$server->enableDPoP($proofValidator, required: true)` refuses token requests without a proof.
* `$resourceServer->enableDPoP($proofValidator, required: true)` refuses Bearer tokens.
* To require it from some clients only, implement `League\OAuth2\Server\Entities\DPoPClientEntityInterface` on the client entity. If `hasDPoPBoundAccessTokens()` returns `true`, the client never gets a token without a proof.

A grant of your own that does not support DPoP is refused if DPoP is required, see [Custom grants and responses](#custom-grants-and-responses).

The implicit grant has no token request, so it can't issue bound tokens. It refuses authorization requests with `dpop_jkt`, and it is refused for clients that have to use DPoP. If all clients have to, which `$server->requiresDPoP()` tells, the [server metadata](/authorization-server/metadata/#what-is-derived-from-the-server) does not list it.

## Opaque tokens and custom validators

If your access tokens are not JWTs of this library, the resource server has to learn the thumbprint in another way. Store `getDPoPKeyThumbprint()` of the entity in `persistNewAccessToken()`. The key is already set then.

A class that implements `AuthorizationValidatorInterface` has to pass the key to `DPoPTokenBinding::check()`:

~~~ php
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\DPoP\DPoPTokenBinding;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;

class OpaqueTokenValidator implements AuthorizationValidatorInterface
{
    public function __construct(private TokenStorage $tokenStorage)
    {
    }

    public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
    {
        // The library passes the token with the Bearer scheme, also if the client used the DPoP scheme
        if (preg_match('/^Bearer +(\S+)$/i', $request->getHeaderLine('Authorization'), $matches) !== 1) {
            throw OAuthServerException::accessDenied('Missing access token');
        }

        // Your own code: returns null for unknown, expired and revoked tokens
        $token = $this->tokenStorage->find(hash('sha256', $matches[1]))
            ?? throw OAuthServerException::accessDenied('Invalid access token');

        // If you use resource indicators: is the token for this API?
        if (!in_array('https://api.example.com/v1', $token['resources'], true)) {
            throw OAuthServerException::accessDenied('The access token is not valid for this resource server');
        }

        DPoPTokenBinding::check(
            $request,
            $token['dpop_jkt'] === null ? null : ['jkt' => $token['dpop_jkt']]
        );

        return $request
            ->withAttribute('oauth_access_token_id', $token['id'])
            ->withAttribute('oauth_client_id', $token['client_id'])
            ->withAttribute('oauth_user_id', $token['user_id'])
            ->withAttribute('oauth_scopes', $token['scopes']);
    }
}
~~~

The second argument of `check()` is the `cnf` claim of the token, or the `cnf` member of an [introspection](/authorization-server/token-revocation-and-introspection/) response. Call the method for every token, also with `null`. If you forget it, a resource server with DPoP enabled throws a `LogicException` and does not accept the token. A resource server **without** DPoP can't notice it, and accepts a bound token like any other.

An entity that creates its own JWT has to add the `cnf` claim itself.

### Tokens that are bound to something else

Tokens with any other member in `cnf` than `jkt` are rejected, with and without DPoP, because nobody would notice if the binding was not checked. If you check one yourself, such as `x5t#S256` for mutual TLS, name it on the validator with `setOtherConfirmationMethods(['x5t#S256'])`. `BearerTokenValidator` and `JwtProfileTokenValidator` have that method. In a validator of your own, pass the list as the third argument of `DPoPTokenBinding::check()`.

## Custom grants and responses

[Custom grants](/authorization-server/custom-grants/) that extend `AbstractGrant` and issue their tokens with its methods support DPoP. Some things are up to you:

* If the grant uses something up, call `assertTokenCanBeIssued()` right before that. It is the last check, because it uses up the proof.
* If a grant builds its own authorization code, add `...$this->getAuthCodeBinding($authorizationRequest)` to the payload.
* If a subclass of `BearerTokenResponse` builds its own refresh token payload, add `...$this->getRefreshTokenBinding()`. If it builds its own response, use `$this->getTokenType()` for `token_type`.

If you forget one of the last two, a `LogicException` is thrown, and no token is sent without the binding. **The library can't notice a lost binding in these cases:**

* Your codes or refresh tokens are not encrypted and decrypted with the inherited `encrypt()` and `decrypt()`, for example because they are random strings, or the payload has no `auth_code_id` or `refresh_token_id`.
* A response type that does not extend `BearerTokenResponse` issues a refresh token that is not bound. If the grant has no `DPoPGrantTypeInterface` either, you also have to check `hasDPoPBoundAccessTokens()` of the client yourself.
* The body of the response can't be read back, so a wrong `token_type` is not seen.
* Your application creates a new authorization request between `validateAuthorizationRequest()` and `completeAuthorizationRequest()`, and does not copy the key with `setDPoPKeyThumbprint()`.
* A grant without `DPoPGrantTypeInterface` does not set the client on the authorization request. The authorization endpoint then can't tell that the client has to use DPoP.

## What can go wrong

* Without `enableDPoP()` the authorization server ignores the `DPoP` header and `dpop_jkt`, and issues Bearer tokens.
* If a client sends a proof and the access token entity does not implement `DPoPBoundTokenInterface`, a `LogicException` is thrown. The same goes for a custom response type without `DPoPResponseTypeInterface`, and for a custom grant that does not extend `AbstractGrant` and lacks `DPoPGrantTypeInterface`.
* Bound codes and refresh tokens stay bound if you disable DPoP. Clients then have to start over.
* A proof is only used up when the client is authenticated and the rest of the request is valid. So a request that failed for another reason does not fill your storage.
* A client that runs in a browser can only read the `DPoP-Nonce` and `WWW-Authenticate` headers if your CORS configuration exposes them.
* A request with more than one `Authorization` header is refused once DPoP is enabled on the resource server.
