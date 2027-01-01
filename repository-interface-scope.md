---
layout: default
title: ScopeRepositoryInterface documentation
permalink: /scope-repository-interface/
---

# Scope Repository Interface

## getScopeEntityByIdentifier() : ScopeEntityInterface

This method is called to validate a scope.

In the unreleased version of this fork, scopes with characters that [RFC 6749](https://tools.ietf.org/html/rfc6749#section-3.3) does not allow are refused before this method is called. Allowed are printable ASCII characters except for the space, `"` and `\`.

If the scope is valid you should return an instance of `\League\OAuth2\Server\Entities\ScopeEntityInterface`. Return `null` for an unknown scope, and the client gets an `invalid_scope` error. You can use the following traits to help you implement the required methods from that interface:

* `\League\OAuth2\Server\Entities\Traits\EntityTrait`
* `\League\OAuth2\Server\Entities\Traits\ScopeTrait`

## finalizeScopes() : ScopeEntityInterface[]

This method is called right before an access token or authorization code is created.

Given a client, grant type and optional user identifier validate the set of scopes requested are valid and optionally append additional scopes or remove requested scopes.

This method is useful for integrating with your own app's permissions system.

When an authorization code is exchanged, the last argument `$authCodeId` is the identifier of the code. You can use it to [record which tokens belong together](/database-setup/#tokens-that-belong-together).

You must return an array of `ScopeEntityInterface` instances; either the original scopes or an updated set.
