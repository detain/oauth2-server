---
layout: default
title: Client authentication
permalink: /authorization-server/client-authentication/
---

# Client authentication

_This page includes changes from the unreleased version of this fork, see the [upgrade guide](/upgrade-guide/#client-authentication)._

Confidential clients have to authenticate at the token endpoint, and at the device authorization, [pushed authorization request](/authorization-server/pushed-authorization-requests/), [revocation and introspection](/authorization-server/token-revocation-and-introspection/) endpoints. These methods are supported:

| Method | The client sends |
| --- | --- |
| `client_secret_basic` | Its identifier and secret in an `Authorization: Basic` header |
| `client_secret_post` | `client_id` and `client_secret` in the body |
| `private_key_jwt` | A JWT that it signed with its private key, see [below](#private_key_jwt) |
| `none` | Only its `client_id`. This is for public clients, where `isConfidential()` returns `false` |

## Client secrets

The library passes the secret to `validateClient()` of your [client repository](/client-repository-interface/). Store only a hash of it:

~~~ php
public function validateClient(string $clientIdentifier, ?string $clientSecret, ?string $grantType): bool
{
    $hash = $this->findSecretHash($clientIdentifier); // your own code

    return $hash !== null && $clientSecret !== null && password_verify($clientSecret, $hash);
}
~~~

Don't use `$grantType` to restrict the grants of a client. This method is only called for clients with a secret. Add [`supportsGrantType()`](/entity-interface-client/#supportsgranttypestring-granttype-bool) to the client entity instead.

A client has to use exactly one method:

* No secret, or an empty one, from a confidential client is refused with `invalid_client` (HTTP 401). `validateClient()` is not called then.
* A Basic header together with a `client_secret` in the body is refused with `invalid_request`, even if both are right.
* A Basic header together with the same `client_id` in the body is fine. Another `client_id` is refused with `invalid_request`. So is a form-encoded identifier in the header if its encoded form is the identifier of another client.
* A Basic header that can't be decoded, is empty or has no user name is refused with `invalid_client`, also if the body has valid credentials. The same goes for a second `Authorization` header next to a Basic header. **This includes a Basic header that is meant for a proxy or web server in front of your application**, see the [upgrade guide](/upgrade-guide/#client-authentication).
* Other schemes, such as `Authorization: Bearer`, are not client authentication. They only matter if the body has no `client_id`, and then the request is refused with `invalid_client`.

The library does not form-decode the Basic credentials, although RFC 6749 tells clients to encode them. So give out secrets that only consist of letters and digits. A client identifier with a colon, such as a URL, can't be used with Basic.

The event [`client.authentication.failed`](/authorization-server/events/) is emitted for every `invalid_client` error, including a missing secret. It is not emitted for `invalid_request`, where no credentials were checked.

## private_key_jwt

A client secret can leak on both sides. With `private_key_jwt` ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523), updated by [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070)) the client signs a short-lived JWT, the assertion, with its private key. You only know the public key, and an assertion can't be used twice.

### 1. Remember used assertions

~~~ php
use League\OAuth2\Server\Repositories\ClientAssertionRepositoryInterface;

class ClientAssertionRepository implements ClientAssertionRepositoryInterface
{
    public function __construct(private \PDO $pdo)
    {
    }

    public function claimClientAssertion(string $assertionId, \DateTimeImmutable $expiresAt): bool
    {
        try {
            // "id" is the primary key of the table
            $this->pdo
                ->prepare('INSERT INTO client_assertions (id, expires_at) VALUES (?, ?)')
                ->execute([$assertionId, $expiresAt->getTimestamp()]);
        } catch (\PDOException $exception) {
            // Integrity constraint violation: the assertion has been used before
            if (str_starts_with((string) $exception->getCode(), '23')) {
                return false;
            }

            throw $exception;
        }

        return true;
    }
}
~~~

The rules are the same as for [DPoP proofs](/authorization-server/dpop/#remembering-used-proofs): one atomic operation, shared by all servers, a binary collation, an exception if the storage fails, and rows are kept until `$expiresAt`.

### 2. Return the public keys of the client

~~~ php
use League\OAuth2\Server\Entities\ClientAssertionEntityInterface;
use League\OAuth2\Server\Entities\Traits\ClientTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;

class ClientEntity implements ClientAssertionEntityInterface
{
    use ClientTrait;
    use EntityTrait;

    // The registered authentication method, and the registered keys as JSON Web Keys
    public string $authMethod = 'client_secret_basic';
    public array $keys = [];

    public function __construct()
    {
        $this->isConfidential = true;
    }

    public function getClientAssertionKeys(): ?array
    {
        return $this->authMethod === 'private_key_jwt' ? $this->keys : null;
    }
}
~~~

Each key is an array such as `['kty' => 'EC', 'crv' => 'P-256', 'x' => '...', 'y' => '...', 'kid' => '2026-11']`.

* `null` means that the client authenticates in another way. **Anything else makes an assertion the only way for this client**, also if no validator is set. Its secret is no longer accepted.
* An empty array means that the client can't authenticate. So decide by the registered method and not by whether there are keys.
* Return the old and the new key while a client changes its key, each with a `kid`. Without a matching `kid` at most 5 keys are tried.
* If the client registered a `jwks_uri`, your application has to fetch and cache it. The library never does. Protect that request against URLs of your internal network.

### 3. Set the validator

~~~ php
use League\OAuth2\Server\ClientAssertion\ClientAssertionValidator;

$assertionValidator = new ClientAssertionValidator('https://as.example.com', $clientAssertionRepository);

$server->setClientAssertionValidator($assertionValidator);
$tokenServer->setClientAssertionValidator($assertionValidator); // if you use the TokenServer
~~~

**The first argument is the issuer identifier, not the URL of the token endpoint.** Use the one of your [server metadata](/authorization-server/metadata/), which then announces `private_key_jwt`. Creating the metadata fails with a `LogicException` if the two differ.

Give both servers the same repository. Otherwise an assertion can be used once at each of them.

The other arguments are optional:

~~~ php
new \League\OAuth2\Server\ClientAssertion\ClientAssertionValidator(
    'https://as.example.com',
    $clientAssertionRepository,
    algorithms: ['ES256', 'RS256'], // the default. ES384, ES512, RS384 and RS512 are also supported
    maxLifetime: 300, // how many seconds ahead an assertion may expire
    leeway: 60, // how many seconds the clock of a client may be off
    clock: $clock // instance of \Psr\Clock\ClockInterface
);
~~~

### What the client sends

The body has these parameters instead of a secret:

* `client_assertion_type` with the value `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
* `client_assertion` with the JWT

The JWT has these claims:

~~~ json
{
  "iss": "client-1",
  "sub": "client-1",
  "aud": "https://as.example.com",
  "exp": 1798761660,
  "jti": "8f14e45f"
}
~~~

`iss` and `sub` are both the client identifier. `aud` has to be the issuer identifier and nothing else, as required by RFC 10070. **Many older client libraries use the URL of the token endpoint, which is refused.**

## What can go wrong

* All problems with an assertion give the same `invalid_client` error, so that nobody can find out which clients exist. The event `client.authentication.failed` is emitted. **The reason is the message of the previous exception**, `$exception->getPrevious()?->getMessage()`. Log it, or the developers of a client have nothing to go by. It never contains anything from the request.
* An assertion is never ignored. A request with `client_assertion` is refused if it also has a secret or a Basic header, if the client is not registered for assertions, or if no validator is set.
* The client has to create a new assertion for every request, also when it repeats one.
* The authorization endpoint does not authenticate clients. With [pushed authorization requests](/authorization-server/pushed-authorization-requests/) they are authenticated before the user gets there.
* A grant that does not extend `AbstractGrant` has to implement `ClientAssertionAwareInterface`, or setting the validator throws a `LogicException`. The same goes for a custom handler of the token server. If your grant overrides `validateClient()`, it has to call `validateClientAssertion()` and `assertNoClientAssertionRequired()`.
* A grant that checks the secret itself and gets the client from `getClientEntityOrFail()` refuses clients that are registered for assertions. To support them, call `validateClient()` instead. If it gets the client directly from the repository, it has to call `assertNoClientAssertionRequired()`, or **a secret would still be accepted for these clients**.
* `client_secret_jwt` and TLS client certificates are not supported.
