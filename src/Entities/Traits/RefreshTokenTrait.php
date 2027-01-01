<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Entities\Traits;

use DateTimeImmutable;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;

use function array_map;
use function array_values;

trait RefreshTokenTrait
{
    protected AccessTokenEntityInterface $accessToken;

    protected DateTimeImmutable $expiryDateTime;

    /**
     * @var string[]|null
     */
    protected ?array $scopeIdentifiers = null;

    /**
     * {@inheritdoc}
     */
    public function setAccessToken(AccessTokenEntityInterface $accessToken): void
    {
        $this->accessToken = $accessToken;
    }

    /**
     * {@inheritdoc}
     */
    public function getAccessToken(): AccessTokenEntityInterface
    {
        return $this->accessToken;
    }

    /**
     * Get the token's expiry date time.
     */
    public function getExpiryDateTime(): DateTimeImmutable
    {
        return $this->expiryDateTime;
    }

    /**
     * Set the date time when the token expires.
     */
    public function setExpiryDateTime(DateTimeImmutable $dateTime): void
    {
        $this->expiryDateTime = $dateTime;
    }

    /**
     * {@inheritdoc}
     */
    public function setScopeIdentifiers(array $scopeIdentifiers): void
    {
        $this->scopeIdentifiers = $scopeIdentifiers;
    }

    /**
     * {@inheritdoc}
     */
    public function getScopeIdentifiers(): array
    {
        // A custom grant may not set them. The scopes of the access token were used before they existed.
        return $this->scopeIdentifiers ?? array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            array_values($this->accessToken->getScopes())
        );
    }
}
