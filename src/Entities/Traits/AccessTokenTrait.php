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
use Lcobucci\JWT\Builder;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\DelegatedTokenInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\JwtKey;
use SensitiveParameter;

/**
 * Default implementation of the access-token entity contract.
 *
 * This trait is aware of {@see ResourceRestrictedTokenInterface} and
 * degrades gracefully if the composing class does not implement it.
 */
trait AccessTokenTrait
{
    private CryptKeyInterface $privateKey;

    private Configuration $jwtConfiguration;

    /**
     * Set the private key used to encrypt this access token.
     */
    public function setPrivateKey(
        #[SensitiveParameter]
        CryptKeyInterface $privateKey
    ): void {
        $this->privateKey = $privateKey;
    }

    /**
     * Initialise the JWT Configuration.
     */
    public function initJwtConfiguration(): void
    {
        $signingKey = JwtKey::forSigning($this->privateKey);

        $this->jwtConfiguration = Configuration::forAsymmetricSigner(
            $signingKey->signer,
            $signingKey->key,
            InMemory::plainText('empty', 'empty')
        );
    }

    /**
     * Configure the JWT builder instance.
     */
    protected function withJwtBuilder(Builder $builder): Builder
    {
        return $builder;
    }

    /**
     * Generate a JWT from the access token
     */
    private function convertToJWT(): Token
    {
        $this->initJwtConfiguration();

        $builder = $this->jwtConfiguration->builder()
            ->permittedFor($this->getClient()->getIdentifier())
            ->identifiedBy($this->getIdentifier())
            ->issuedAt(new DateTimeImmutable())
            ->canOnlyBeUsedAfter(new DateTimeImmutable())
            ->expiresAt($this->getExpiryDateTime())
            ->relatedTo($this->getSubjectIdentifier())
            ->withClaim('scopes', $this->getScopes());

        // RFC 8707 suggests `aud` for the resources, but this library has always put the client ID there and
        // resource servers read it from there. So the resources go into a custom claim.
        $resources = $this->resolveResourceIndicators();
        if ($resources !== []) {
            $builder = $builder->withClaim('resource', $resources);
        }

        // RFC 9470, section 6.1
        if ($this instanceof AuthenticationContextAwareInterface) {
            foreach ($this->getAuthenticationContext()?->toClaims() ?? [] as $name => $value) {
                $builder = $builder->withClaim($name, $value);
            }
        }

        // RFC 9449, section 6.1
        if ($this instanceof DPoPBoundTokenInterface && $this->getDPoPKeyThumbprint() !== null) {
            $builder = $builder->withClaim('cnf', ['jkt' => $this->getDPoPKeyThumbprint()]);
        }

        // RFC 8693, section 4.1
        if ($this instanceof DelegatedTokenInterface && $this->getActor() !== null) {
            $builder = $builder->withClaim('act', $this->getActor()->toClaim());
        }

        // RFC 8693, section 4.4
        if ($this instanceof MayActTokenInterface && $this->getMayAct() !== null) {
            $builder = $builder->withClaim('may_act', $this->getMayAct());
        }

        return $this->withJwtBuilder($builder)
            ->getToken($this->jwtConfiguration->signer(), $this->jwtConfiguration->signingKey());
    }

    /**
     * Resolve RFC 8707 resource indicators for the JWT `resource` custom claim.
     * When the entity opts in via
     * {@see \League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface}
     * and supplies a non-empty resource list, those values are included;
     * otherwise an empty list is returned (no resources restriction).
     *
     * @return list<non-empty-string>
     */
    private function resolveResourceIndicators(): array
    {
        if ($this instanceof ResourceRestrictedTokenInterface) {
            return $this->getResources();
        }

        return [];
    }

    /**
     * Generate a string representation from the access token
     */
    public function toString(): string
    {
        return $this->convertToJWT()->toString();
    }

    abstract public function getClient(): ClientEntityInterface;

    abstract public function getExpiryDateTime(): DateTimeImmutable;

    /**
     * @return non-empty-string|null
     */
    abstract public function getUserIdentifier(): string|null;

    /**
     * @return ScopeEntityInterface[]
     */
    abstract public function getScopes(): array;

    /**
     * @return non-empty-string
     */
    abstract public function getIdentifier(): string;

    /**
     * @return non-empty-string
     */
    private function getSubjectIdentifier(): string
    {
        return $this->getUserIdentifier() ?? $this->getClient()->getIdentifier();
    }
}
