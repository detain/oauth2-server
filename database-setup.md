---
layout: default
title: Database Setup
permalink: /database-setup/
---

# Database Setup

This library has been developed so that you can use any type of backend storage; relational, document, key value, columnar or even hardcoded.

The documentation for each of the repository interfaces describes what sort of data you might want to store not how to store it.

Please note that IDs for users and clients should be globally unique. For the authorization grant, the subject of the JWT bearer token will 
typically identify an authorized accessor for which the access token is being requested (i.e. the resource owner or an authorized delegate).
For client authentication, the subject will be the Client ID. Having globally unique IDs for these records will make it easier to identify
the subject of the bearer token.

* [Access Token Repository Interface documentation](/access-token-repository-interface/)
* [Client Repository Interface documentation](/client-repository-interface/)
* [Refresh Token Repository Interface documentation](/refresh-token-repository-interface/)
* [Scope Repository Interface documentation](/scope-repository-interface/)
* [Auth Code Repository Interface documentation](/auth-code-repository-interface/)
* [User Repository Interface documentation](/user-repository-interface/)

## Example schema

This is an example for MySQL. Nothing in the library depends on these names, but the examples in this documentation use them. Clients, scopes and users are not included, because most applications already have them. The tables from `dpop_proofs` on are only needed for features in the unreleased version of this fork.

~~~ sql
CREATE TABLE auth_codes (
    id VARCHAR(100) NOT NULL PRIMARY KEY,
    client_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    scopes TEXT NOT NULL,
    revoked TINYINT NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE access_tokens (
    id VARCHAR(100) NOT NULL PRIMARY KEY,
    authorization_id VARCHAR(100) NULL,
    client_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NULL,
    scopes TEXT NOT NULL,
    revoked TINYINT NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE refresh_tokens (
    id VARCHAR(100) NOT NULL PRIMARY KEY,
    access_token_id VARCHAR(100) NOT NULL,
    authorization_id VARCHAR(100) NULL,
    client_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NULL,
    scopes TEXT NOT NULL,
    revoked TINYINT NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE device_codes (
    id VARCHAR(100) NOT NULL PRIMARY KEY,
    user_code VARCHAR(20) NOT NULL UNIQUE,
    client_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NULL,
    user_approved TINYINT NOT NULL DEFAULT 0,
    scopes TEXT NOT NULL,
    last_polled_at BIGINT NULL,
    revoked TINYINT NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE dpop_proofs (
    id CHAR(43) NOT NULL PRIMARY KEY,
    expires_at BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE client_assertions (
    id CHAR(43) NOT NULL PRIMARY KEY,
    expires_at BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE pushed_authorization_requests (
    reference CHAR(64) NOT NULL PRIMARY KEY,
    payload MEDIUMTEXT NOT NULL,
    keep_until BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE revoked_authorizations (
    id VARCHAR(100) NOT NULL PRIMARY KEY,
    expires_at BIGINT NOT NULL
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

-- To find the tokens that belong together
CREATE INDEX access_tokens_authorization ON access_tokens (authorization_id);
CREATE INDEX refresh_tokens_authorization ON refresh_tokens (authorization_id);
CREATE INDEX refresh_tokens_access_token ON refresh_tokens (access_token_id);

-- To revoke everything of a user, or of a client
CREATE INDEX access_tokens_user ON access_tokens (user_id, client_id);
CREATE INDEX access_tokens_client ON access_tokens (client_id);
CREATE INDEX refresh_tokens_user ON refresh_tokens (user_id, client_id);
CREATE INDEX refresh_tokens_client ON refresh_tokens (client_id);

-- To delete expired rows
CREATE INDEX auth_codes_expiry ON auth_codes (expires_at);
CREATE INDEX access_tokens_expiry ON access_tokens (expires_at);
CREATE INDEX refresh_tokens_expiry ON refresh_tokens (expires_at);
CREATE INDEX device_codes_expiry ON device_codes (expires_at);
CREATE INDEX dpop_proofs_expiry ON dpop_proofs (expires_at);
CREATE INDEX client_assertions_expiry ON client_assertions (expires_at);
CREATE INDEX pushed_requests_expiry ON pushed_authorization_requests (keep_until);
CREATE INDEX revoked_authorizations_expiry ON revoked_authorizations (expires_at);
~~~

* **Use a binary collation** for identifiers and scopes, such as `utf8mb4_bin`. Many default collations of MySQL treat `read`, `READ` and `réad` as equal.
* **For SQLite**, leave out `DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`. **For PostgreSQL**, do the same, and replace `TINYINT` with `SMALLINT` and `MEDIUMTEXT` with `TEXT`. Both compare text exactly by default. The other statements in this documentation work with all three.
* The dates are Unix timestamps. Delete expired rows regularly. In MySQL, do it in small batches, for example with `LIMIT 1000`, because new rows may have to wait for a long `DELETE`.
* Keep the indexes. Without them, MySQL reads and locks the whole table to revoke the tokens of one authorization, and other clients have to wait.
* `id` has room for the default identifiers of 80 characters, see [Custom token identifiers](/authorization-server/custom-token-identifier-generator/).

## Using something up

Codes, refresh tokens, proofs and assertions may only be used once. If two requests arrive at the same moment, only one of them may win. So each of these is **one** statement, and the repository method returns whether it changed or inserted a row:

| Method | Statement |
| --- | --- |
| [`claimAuthCode()`](/security-hardening/#atomic-single-use) | `UPDATE auth_codes SET revoked = 1 WHERE id = ? AND revoked = 0` |
| [`claimRefreshToken()`](/security-hardening/#atomic-single-use) | `UPDATE refresh_tokens SET revoked = 1 WHERE id = ? AND revoked = 0` |
| [`claimDeviceCode()`](/authorization-server/device-code-grant/#the-entity-and-the-repository) | `UPDATE device_codes SET revoked = 1 WHERE id = ? AND revoked = 0` |
| [`claimProof()`](/authorization-server/dpop/#remembering-used-proofs) | `INSERT INTO dpop_proofs (id, expires_at) VALUES (?, ?)` |
| [`claimClientAssertion()`](/authorization-server/client-authentication/#private_key_jwt) | `INSERT INTO client_assertions (id, expires_at) VALUES (?, ?)` |
| [`claimPushedAuthorizationRequest()`](/authorization-server/pushed-authorization-requests/#storing-the-requests) | `DELETE FROM pushed_authorization_requests WHERE reference = ?` |

For the two `INSERT` statements, a violation of the primary key means that the value was used before. Run all of them outside of a transaction that could be rolled back later, and on the primary database, not on a replica.

## Tokens that belong together

If a code or refresh token is [used twice](/security-hardening/#reuse-events), you should revoke all tokens of the same authorization. `authorization_id` makes that possible without logging the user out of other sessions. The library does not pass it to your repositories directly, but you can find it out:

* **When a code is exchanged**, `finalizeScopes()` of the scope repository gets the identifier of the code as its last argument. Use it as the `authorization_id` of the access token that is stored next.
* **When a token is refreshed**, `revokeAccessToken()` is called with the identifier of the previous access token before the new one is stored. Look it up with `SELECT authorization_id FROM refresh_tokens WHERE access_token_id = ?`. Don't use the table `access_tokens` for that: the old access token has often expired by then, and its row may be deleted.
* **Without a code**, for example in the device code grant, use the identifier of the new access token itself.
* **For a refresh token**, copy it from the access token, `$refreshToken->getAccessToken()->getIdentifier()`.

Only keep such a value for the current request. In a process that handles several requests, it must not end up in the next one. `finalizeScopes()` is called first in every request that issues a token, so set the value each time there, also if `$authCodeId` is `null`.

### Revoking an authorization

Another request may be storing new tokens at the same moment. So first write down that the authorization is revoked, and then revoke the tokens. This is for the listener of the [reuse events](/security-hardening/#reuse-events), in this order:

| Step | Statement |
| --- | --- |
| Find the authorization | For a code, it is `getAuthCodeId()` of the event. For a refresh token, `SELECT authorization_id FROM refresh_tokens WHERE id = ?` with `getRefreshTokenId()` |
| Write it down | `INSERT INTO revoked_authorizations (id, expires_at) VALUES (?, ?)` |
| Revoke the access tokens | `UPDATE access_tokens SET revoked = 1 WHERE authorization_id = ?` |
| Revoke the refresh tokens | `UPDATE refresh_tokens SET revoked = 1 WHERE authorization_id = ?` |

If the `INSERT` violates the primary key, the authorization was revoked before. Go on with the other statements then. Keep the row as long as a refresh token lives.

`persistNewAccessToken()` and `persistNewRefreshToken()` check this **after** they have stored the token:

| Step | Statement |
| --- | --- |
| Was it revoked? | `SELECT id FROM revoked_authorizations WHERE id = ?` |
| If there is a row | `UPDATE access_tokens SET revoked = 1 WHERE id = ?`, or the same for `refresh_tokens` |

Whichever request is first, one of the two revokes the token. This needs each statement to be committed right away, so don't run them in a transaction.

## What the rows are worth

Somebody who can read the tables can't use the identifiers of authorization codes, refresh tokens and default access tokens. The client gets them in encrypted or signed form, which needs your keys.

There are three exceptions:

* **Opaque access tokens.** If the client gets the identifier itself, store only a hash of it, such as `hash('sha256', $token)`.
* **Pushed authorization requests.** `reference` is the secret part of the `request_uri`, and `payload` can be read. It has all parameters of the request, such as `state` and `login_hint`. Delete the rows as soon as `keep_until` has passed.
* **Device codes.** The client gets the identifier as it is, so a row that is not yet used or expired is a credential. Keep them short-lived, see [Device code grant](/authorization-server/device-code-grant/#what-can-go-wrong).
