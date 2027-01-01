---
layout: default
title: Device code grant
permalink: /authorization-server/device-code-grant/
---

# Device code grant

_This page includes changes from the unreleased version of this fork, see the [upgrade guide](/upgrade-guide/#device-code-grant)._

The device code grant ([RFC 8628](https://tools.ietf.org/html/rfc8628)) is for devices without a browser or a good way to type, such as televisions and command line tools. The user approves the request on another device, for example a phone.

## Flow

1. The device sends a request to the device authorization endpoint. It gets a `device_code`, which it keeps to itself, and a short `user_code`.
2. It shows the `user_code` and the `verification_uri` to the user.
3. The user opens the URI on another device, logs in, enters the user code and approves or denies the request.
4. Meanwhile the device asks the token endpoint for tokens every few seconds, until the user has decided.

### The device authorization request

The client sends a POST request with its [credentials](/authorization-server/client-authentication/) and an optional `scope`. Confidential clients have to authenticate, public clients only send their `client_id`. The response is:

~~~ json
{
  "device_code": "3f0a...",
  "user_code": "BCDFGHJK",
  "verification_uri": "https://as.example.com/device",
  "expires_in": 600
}
~~~

### The token request

The client polls the token endpoint with a POST request, with its credentials and these parameters:

* `grant_type` with the value `urn:ietf:params:oauth:grant-type:device_code`
* `device_code` from the response above
* `resource` is optional, see [Resource indicators](/authorization-server/resource-indicators/). It is only accepted here, not in the device authorization request

Until there are tokens, it gets one of these errors:

| `error` | Status | Meaning |
| --- | --- | --- |
| `authorization_pending` | 400 | The user has not decided yet. Try again after the interval |
| `slow_down` | 400 | The same, but the last request was less than the interval ago. The client has to wait 5 seconds longer between requests from now on |
| `access_denied` | 400 | The user denied the request |
| `expired_token` | 400 | The device code has expired. Start again |
| `invalid_grant` | 400 | The device code does not exist |
| `invalid_request` | 400 | The device code was already used, or belongs to another client |

After the approval the response is the usual one, with an access token and, if the client [may have one](/authorization-server/refresh-token-grant/#who-gets-a-refresh-token), a refresh token. To let clients use it, also enable the [refresh token grant](/authorization-server/refresh-token-grant/#setup) on the same server.

## The entity and the repository

~~~ php
use League\OAuth2\Server\Entities\DeviceCodeEntityInterface;
use League\OAuth2\Server\Entities\Traits\DeviceCodeTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class DeviceCodeEntity implements DeviceCodeEntityInterface
{
    use DeviceCodeTrait;
    use EntityTrait;
    use TokenEntityTrait;
}
~~~

This repository uses the table `device_codes` of the [example schema](/database-setup/#example-schema). `DeviceCodeClaimRepositoryInterface` is optional and makes sure that a code is only used once:

~~~ php
use League\OAuth2\Server\Entities\DeviceCodeEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;

class DeviceCodeRepository implements DeviceCodeRepositoryInterface, DeviceCodeClaimRepositoryInterface
{
    public function __construct(
        private \PDO $pdo,
        private ClientRepositoryInterface $clientRepository,
        private ScopeRepositoryInterface $scopeRepository
    ) {
    }

    public function getNewDeviceCode(): DeviceCodeEntityInterface
    {
        return new DeviceCodeEntity();
    }

    public function persistDeviceCode(DeviceCodeEntityInterface $deviceCodeEntity): void
    {
        $id = $deviceCodeEntity->getIdentifier();
        $userId = $deviceCodeEntity->getUserIdentifier();

        if ($userId !== null) {
            // The user has decided. Don't touch `revoked`, and don't replace the decision of somebody else
            $this->execute(
                'UPDATE device_codes SET user_id = ?, user_approved = ? WHERE id = ? AND revoked = 0 AND (user_id IS NULL OR user_id = ?)',
                [$userId, (int) $deviceCodeEntity->getUserApproved(), $id, $userId]
            );

            return;
        }

        if ($deviceCodeEntity->getLastPolledAt() !== null) {
            // The client has polled. The user may have decided in the meantime, so only store the time
            $this->execute(
                'UPDATE device_codes SET last_polled_at = ? WHERE id = ?',
                [$deviceCodeEntity->getLastPolledAt()->getTimestamp(), $id]
            );

            return;
        }

        $scopes = array_map(static fn (ScopeEntityInterface $scope) => $scope->getIdentifier(), $deviceCodeEntity->getScopes());

        try {
            $this->execute(
                'INSERT INTO device_codes (id, user_code, client_id, scopes, expires_at) VALUES (?, ?, ?, ?, ?)',
                [
                    $id,
                    $deviceCodeEntity->getUserCode(),
                    $deviceCodeEntity->getClient()->getIdentifier(),
                    implode(' ', $scopes),
                    $deviceCodeEntity->getExpiryDateTime()->getTimestamp(),
                ]
            );
        } catch (\PDOException $exception) {
            // The device code or the user code exists already, so the library tries again with new ones
            if (str_starts_with((string) $exception->getCode(), '23')) {
                throw UniqueTokenIdentifierConstraintViolationException::create();
            }

            throw $exception;
        }
    }

    public function getDeviceCodeEntityByDeviceCode(string $deviceCodeEntity): ?DeviceCodeEntityInterface
    {
        // In spite of its name, the argument is the device code
        $row = $this->execute('SELECT * FROM device_codes WHERE id = ?', [$deviceCodeEntity])->fetch(\PDO::FETCH_ASSOC);
        $client = $row ? $this->clientRepository->getClientEntity($row['client_id']) : null;

        if ($client === null) {
            return null;
        }

        $entity = new DeviceCodeEntity();
        $entity->setIdentifier($row['id']);
        $entity->setUserCode($row['user_code']);
        $entity->setClient($client);
        $entity->setExpiryDateTime(new \DateTimeImmutable('@' . $row['expires_at']));

        foreach (array_filter(explode(' ', $row['scopes'])) as $identifier) {
            $scope = $this->scopeRepository->getScopeEntityByIdentifier($identifier);

            if ($scope !== null) {
                $entity->addScope($scope);
            }
        }

        if ($row['user_id'] !== null) {
            $entity->setUserIdentifier($row['user_id']);
            $entity->setUserApproved((bool) $row['user_approved']);
        }

        if ($row['last_polled_at'] !== null) {
            $entity->setLastPolledAt(new \DateTimeImmutable('@' . $row['last_polled_at']));
        }

        return $entity;
    }

    public function claimDeviceCode(string $codeId): bool
    {
        return $this->execute('UPDATE device_codes SET revoked = 1 WHERE id = ? AND revoked = 0', [$codeId])->rowCount() === 1;
    }

    public function revokeDeviceCode(string $codeId): void
    {
        $this->execute('UPDATE device_codes SET revoked = 1 WHERE id = ?', [$codeId]);
    }

    public function isDeviceCodeRevoked(string $codeId): bool
    {
        // A code that does not exist counts as revoked
        return (string) $this->execute('SELECT revoked FROM device_codes WHERE id = ?', [$codeId])->fetchColumn() !== '0';
    }

    /**
     * Not part of the interface: for your verification page
     */
    public function findDeviceCode(string $userCode): ?string
    {
        return $this->execute(
            'SELECT id FROM device_codes WHERE user_code = ? AND user_id IS NULL AND revoked = 0 AND expires_at > ?',
            [$userCode, time()]
        )->fetchColumn() ?: null;
    }

    private function execute(string $sql, array $parameters): \PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        $statement->execute($parameters);

        return $statement;
    }
}
~~~

**`persistDeviceCode()` is called at three moments:** for a new code, every time the client polls for a pending code, and when the user has decided. The entity may have been loaded before something else changed the row. So when the code exists already:

* A poll must not overwrite the decision of the user.
* It must never reset `revoked`, or a used code works again.

An `INSERT ... ON DUPLICATE KEY UPDATE` or `save()` of an ORM that writes all columns makes both mistakes.

## Setup

~~~ php
$grant = new \League\OAuth2\Server\Grant\DeviceCodeGrant(
    $deviceCodeRepository,
    $refreshTokenRepository,
    new \DateInterval('PT10M'), // lifetime of the device code
    'https://as.example.com/device', // the verification URI, a page of yours
    5 // seconds between two polls, 5 is the default
);

$server->enableGrantType($grant, new \DateInterval('PT1H'));
~~~

* `$grant->setIntervalVisibility(true)` adds `interval` to the response. Call it if you change the interval, because clients assume 5 seconds otherwise.
* `$grant->setIncludeVerificationUriComplete(true)` adds `verification_uri_complete`, which has the user code in the query, for example for a QR code. The verification URI must not have a query of its own then.

Besides the [token endpoint](/authorization-server/refresh-token-grant/#implementation), you need the device authorization endpoint:

~~~ php
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

$app->post('/device_authorization', function (ServerRequestInterface $request, ResponseInterface $response) use ($server) {

    try {

        return $server->respondToDeviceAuthorizationRequest($request, $response);

    } catch (\League\OAuth2\Server\Exception\OAuthServerException $exception) {

        return $exception->generateHttpResponse($response);

    }
});
~~~

If you publish [server metadata](/authorization-server/metadata/#other-endpoints), set this URL with `setDeviceAuthorizationEndpoint()`. The library does not notice if it is missing.

## The verification page

This page is your own code. It needs the same protection as the [consent page](/authorization-server/auth-code-grant/#the-authorization-endpoint). Let the user log in first, and then ask for the user code in a form that is sent with POST:

~~~ php
// $session, $attempts and $page are your own code
if (!$session->isValidCsrfToken($request->getParsedBody()['csrf_token'] ?? null)) {
    return $page->showError('Please try again.');
}

if (!$attempts->isAllowed($session->getUserId())) {
    return $page->showError('Too many attempts. Try again later.');
}

// Accept lower case letters, spaces and dashes
$input = $request->getParsedBody()['user_code'] ?? '';
$userCode = strtoupper(preg_replace('/[^a-z]/i', '', is_string($input) ? $input : ''));
$deviceCode = $deviceCodeRepository->findDeviceCode($userCode);

if ($deviceCode === null) {
    $attempts->addFailure($session->getUserId());

    return $page->showError('This code is unknown or has expired.');
}

// Never send the device code to the browser. The user may have several tabs open, so keep it by its user code
$session->set('device_code.' . $userCode, $deviceCode);

// A second form, with $userCode in a hidden field
return $page->askForApproval($deviceCode, $userCode);
~~~

On the approval page, show which client asks for which scopes, **show the user code, and ask whether the device shows the same one**. When the user has decided, store the decision:

~~~ php
if (!$session->isValidCsrfToken($request->getParsedBody()['csrf_token'] ?? null)) {
    return $page->showError('Please try again.');
}

// The code from the hidden field, so that the decision is about the device on the page
$userCode = $request->getParsedBody()['user_code'] ?? null;
$deviceCode = is_string($userCode) ? $session->get('device_code.' . $userCode) : null;

if ($deviceCode === null) {
    return $page->showError('This code is unknown or has expired.');
}

$approved = ($request->getParsedBody()['decision'] ?? null) === 'approve';
$server->completeDeviceAuthorizationRequest($deviceCode, $session->getUserId(), $approved);

// Something else may have been faster, so look at what was stored
$stored = $deviceCodeRepository->getDeviceCodeEntityByDeviceCode($deviceCode);

if ($stored?->getUserIdentifier() !== $session->getUserId() || $stored->getUserApproved() !== $approved) {
    return $page->showError('Your decision came too late.');
}

return $page->showDecision($approved);
~~~

`completeDeviceAuthorizationRequest()` throws an `OAuthServerException` if the code is expired, was used, or was completed by another user. The same user can change the decision until the client has its tokens. If somebody approves, then changes to "deny", and the device polls in between, it has its tokens already. Offer to revoke them in that case.

* **Limit the attempts.** A user code has 8 letters of an alphabet of 20, which is about 34 bits. That is only enough if nobody can try many of them. Limit the attempts per user and per address, and give the codes a short lifetime.
* **Ask for the approval even if the code came from the URL.** With `verification_uri_complete`, only fill in the code in the first form, and let the user send it. An attacker can start the flow and send the link or the code to somebody else. If that person approves, the attacker gets the tokens. Tell users to continue only if they have the device in front of them and have just started this themselves.
* Send `Content-Security-Policy: frame-ancestors 'none'` with these pages.

## What can go wrong

* **Device codes are stored in a usable form.** Unlike authorization codes, they are not encrypted: the client gets the identifier from your table as it is. Somebody who can read the table can wait for the approval and get the tokens of a public client first. For a confidential client, its credentials are needed as well. Keep the lifetime short, delete used and expired rows, and keep device codes out of logs.
* Without `DeviceCodeClaimRepositoryInterface`, two requests at the same moment can both get tokens for one code.
* If issuing the tokens fails after the claim, the code stays used, and the user has to start again.
* Anyone who knows the identifier of a public client can store device codes. [Limit the rate](/security-hardening/#rate-limiting) of both endpoints.
* Delete expired rows also because their user codes can't be given out again.
* There is no [reuse event](/security-hardening/#reuse-events) for device codes, and no [step-up authentication](/authorization-server/step-up-authentication/) for this grant.
