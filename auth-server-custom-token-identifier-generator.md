---
layout: default
title: Custom token identifiers
permalink: /authorization-server/custom-token-identifier-generator/
---

# Custom token identifiers

Every authorization code, access token, refresh token and device code has an identifier. By default it is 40 random bytes in hexadecimal notation, so 80 characters. You can change that, for example to shorten them or to add a prefix that tools for finding leaked secrets recognise.

The library calls `setIdentifier()` of the entity with the random value before the token is stored. Override the method to use another one:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class AccessTokenEntity implements AccessTokenEntityInterface
{
    use AccessTokenTrait;
    use EntityTrait;
    use TokenEntityTrait;

    public function setIdentifier(string $identifier): void
    {
        // Ignore the argument, and use 32 random bytes with a prefix
        $this->identifier = 'example_at_' . bin2hex(random_bytes(32));
    }
}
~~~

The same works for the other entities. In an entity that your repository also loads from the database, such as a device code, set `$this->identifier` in another way there. Otherwise the loaded entity gets a new identifier.

To change the identifiers of all codes and tokens that a grant issues, you can instead extend the grant and override `generateUniqueIdentifier(int $length = 40): string`.

## Rules

* **Use at least 16 bytes (128 bits) from `random_bytes()`.** Don't use counters, timestamps, `uniqid()`, `mt_rand()` or UUIDs that contain the time (versions 1, 6 and 7). UUID version 4 has 122 random bits.
* This matters most if the identifier itself is the token, as with [opaque access tokens](/authorization-server/token-revocation-and-introspection/#opaque-access-tokens) and device codes. Whoever guesses it has access. A JWT is protected by its signature, and codes and refresh tokens by their encryption.
* Don't put personal data or anything about the user in it. Identifiers end up in logs.
* Make the database column long enough. MySQL without strict mode cuts off longer values.

## Collisions

If the identifier already exists, throw `UniqueTokenIdentifierConstraintViolationException` in the `persistNew...()` method of the repository:

~~~ php
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;

public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
{
    try {
        $this->insert($accessTokenEntity); // your own code
    } catch (\PDOException $exception) {
        if (str_starts_with((string) $exception->getCode(), '23')) {
            throw \League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException::create();
        }

        throw $exception;
    }
}
~~~

The library then calls `setIdentifier()` again and retries, up to 10 attempts in total. So the method has to return a new value each time. If it always sets the same one, the request fails with this exception.
