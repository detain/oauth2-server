---
layout: default
title: ClientRepositoryInterface documentation
permalink: /client-repository-interface/
---

# Client Repository Interface

## getClientEntity() : ClientEntityInterface

This method should return an implementation of `\League\OAuth2\Server\Entities\ClientEntityInterface`. You can use the following traits to help you implement the required methods from that interface:

* `\League\OAuth2\Server\Entities\Traits\ClientTrait`
* `\League\OAuth2\Server\Entities\Traits\EntityTrait`

See [Client Entity Interface](/entity-interface-client/#example) for an example. Return `null` if there is no client with this identifier.

## validateClient() : bool

This method is called to validate a client's credentials.

The client secret may or may not be provided depending on the request sent by the client. If the client is confidential (i.e. is capable of securely storing a secret) then the secret must be validated.

**Don't rely on this method to restrict the grant types of a client.** It is not called for public clients, and not for clients that authenticate with a signed JWT. Add [`supportsGrantType()`](/entity-interface-client/#supportsgranttypestring-granttype-bool) to your client entity instead, which is checked for all clients.

If the client's credentials are validated you should return `true`, otherwise return `false`.

In the unreleased version of this fork, this method is not called if a confidential client sends no secret, or if the client authenticates with a signed JWT. The grant type is `null` for the revocation and introspection endpoints. See [Client authentication](/authorization-server/client-authentication/) for an example and for the other methods.
