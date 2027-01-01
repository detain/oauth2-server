---
layout: default
title: ClientEntityInterface documentation
permalink: /entity-interface-client/
---

# Client Entity Interface

## Example

`ClientTrait` has the getters, but no setters. Set its protected properties in your class:

~~~ php
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\Traits\ClientTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;

class ClientEntity implements ClientEntityInterface
{
    use ClientTrait;
    use EntityTrait;

    /**
     * @param string[] $redirectUris
     * @param string[] $grantTypes
     */
    public function __construct(
        string $identifier,
        string $name,
        array $redirectUris,
        bool $isConfidential,
        private array $grantTypes
    ) {
        $this->setIdentifier($identifier);
        $this->name = $name;
        $this->redirectUri = $redirectUris;
        $this->isConfidential = $isConfidential;
    }

    public function supportsGrantType(string $grantType): bool
    {
        return in_array($grantType, $this->grantTypes, true);
    }
}
~~~

Without `isConfidential`, a client is public.

## getIdentifier() : string

This method should return a non-empty string representing the client's unique identifier.

## getName() : string

Return the client's name.

## getRedirectUri(): string|string[]

If a client has just one redirect URI associated with it, this method will return that redirect URI as a string. If the client has multiple redirect URIs registered, an array will be returned containing all of the registered redirect URIs.

## isConfidential(): bool

This method can be used to check if the client is confidential or not. Confidential clients are able to securely authenticate with authorization servers. If a client is not confidential, it is called a public client and is unable to use registered secrets, as it cannot keep them secure. Applications running in the browser or on a mobile device are unable to keep client secrets secure.

## Optional interfaces

_These interfaces are in the unreleased version of this fork._

Implement them in addition to this interface if you need them. They are in the namespace `League\OAuth2\Server\Entities`:

* `ClientAssertionEntityInterface` - `getClientAssertionKeys(): ?array` returns the public keys of a client that [authenticates with a signed JWT](/authorization-server/client-authentication/#private_key_jwt). It extends `ClientEntityInterface`
* `DPoPClientEntityInterface` - `hasDPoPBoundAccessTokens(): bool` tells whether the client [has to use DPoP](/authorization-server/dpop/#requiring-dpop)
* `PushedAuthorizationRequestClientInterface` - `requiresPushedAuthorizationRequests(): bool` tells whether the client [has to push its authorization requests](/authorization-server/pushed-authorization-requests/#requiring-it)

## supportsGrantType(string $grantType): bool

This method is not part of the interface yet, but the library calls it if your client entity has it. **It is the way to restrict the grants that a client may use**, and it works for every kind of client, however it authenticates. A client without the method may use all enabled grants.

If it returns `false`, the client gets an `unauthorized_client` error. `$grantType` is the value of the `grant_type` parameter, such as `authorization_code`, `client_credentials` or `urn:ietf:params:oauth:grant-type:device_code`, and `implicit` for the implicit grant. A client that gets `false` for `refresh_token` does not receive refresh tokens.
