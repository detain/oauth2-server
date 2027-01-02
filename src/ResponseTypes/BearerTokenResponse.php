<?php

/**
 * OAuth 2.0 Bearer Token Response.
 *
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ResponseTypes;

use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\ClockAwareInterface;
use League\OAuth2\Server\ClockAwareTrait;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\DPoPClientEntityInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;

use function array_map;
use function array_merge;
use function implode;
use function is_array;
use function json_decode;
use function json_encode;

class BearerTokenResponse extends AbstractResponseType implements ClockAwareInterface, DPoPResponseTypeInterface, GrantedResourcesAwareInterface, IssuedTokenTypeAwareInterface
{
    use ClockAwareTrait;

    /**
     * @var non-empty-string|null
     */
    private ?string $dpopKeyThumbprint = null;

    /**
     * @var list<non-empty-string>|null
     */
    private ?array $grantedResources = null;

    private ?string $issuedTokenType = null;

    /**
     * {@inheritdoc}
     */
    public function setIssuedTokenType(string $issuedTokenType): void
    {
        $this->issuedTokenType = $issuedTokenType;
    }

    /**
     * {@inheritdoc}
     */
    public function setGrantedResources(array $resources): void
    {
        $this->grantedResources = $resources;
    }

    /**
     * {@inheritdoc}
     */
    public function setDPoPKeyThumbprint(string $keyThumbprint): void
    {
        $this->dpopKeyThumbprint = $keyThumbprint;
    }

    /**
     * {@inheritdoc}
     *
     * @throws OAuthServerException If the client must use DPoP and the grant did not check that
     * @throws LogicException       If the access token is not bound to the DPoP key of the client
     */
    public function setAccessToken(
        #[SensitiveParameter]
        AccessTokenEntityInterface $accessToken
    ): void {
        $keyThumbprint = self::getKeyThumbprint($accessToken);

        if ($this->dpopKeyThumbprint !== null && $this->dpopKeyThumbprint !== $keyThumbprint) {
            throw new LogicException('The grant did not bind the access token to the DPoP key of the client');
        }

        $client = $accessToken->getClient();

        if ($keyThumbprint === null && $client instanceof DPoPClientEntityInterface && $client->hasDPoPBoundAccessTokens()) {
            throw OAuthServerException::invalidDPoPProof('A DPoP proof is required');
        }

        parent::setAccessToken($accessToken);
    }

    /**
     * Get the `issued_token_type` of a token exchange. A subclass that builds its own response must add it and the scope,
     * if it is not null (RFC 8693, section 2.2.1).
     */
    protected function getIssuedTokenType(): ?string
    {
        return $this->issuedTokenType;
    }

    public function generateHttpResponse(ResponseInterface $response): ResponseInterface
    {
        $expireDateTime = $this->accessToken->getExpiryDateTime()->getTimestamp();

        $responseParams = [
            'token_type'   => $this->getTokenType(),
            'expires_in'   => $expireDateTime - $this->now()->getTimestamp(),
            'access_token' => $this->accessToken->toString(),
        ];

        if (isset($this->refreshToken)) {
            $refreshTokenPayload = [
                    ...$this->getRefreshTokenBinding(),
                    'client_id'        => $this->accessToken->getClient()->getIdentifier(),
                    'refresh_token_id' => $this->refreshToken->getIdentifier(),
                    'access_token_id'  => $this->accessToken->getIdentifier(),
                    'scopes'           => $this->refreshToken->getScopeIdentifiers(),
                    'user_id'          => $this->accessToken->getUserIdentifier(),
                    'expire_time'      => $this->refreshToken->getExpiryDateTime()->getTimestamp(),
                    ...$this->getRefreshTokenAuthenticationContext(),
                    ...$this->getRefreshTokenMayAct(),
            ];

            $resources = $this->getRefreshTokenResources();

            if ($resources !== []) {
                $refreshTokenPayload['resources'] = $resources;
            }

            $refreshTokenPayload = json_encode($refreshTokenPayload);

            if ($refreshTokenPayload === false) {
                throw new LogicException('Error encountered JSON encoding the refresh token payload');
            }

            $responseParams['refresh_token'] = $this->encrypt($refreshTokenPayload);
        }

        if ($this->issuedTokenType !== null) {
            $responseParams['issued_token_type'] = $this->issuedTokenType;
        }

        $responseParams = json_encode(array_merge(
            $this->getScopeParam($this->accessToken),
            $this->getExtraParams($this->accessToken),
            $responseParams
        ));

        if ($responseParams === false) {
            throw new LogicException('Error encountered JSON encoding response parameters');
        }

        $response = $response
            ->withStatus(200)
            ->withHeader('pragma', 'no-cache')
            ->withHeader('cache-control', 'no-store')
            ->withHeader('content-type', 'application/json; charset=UTF-8');

        $response->getBody()->write($responseParams);

        return $response;
    }

    /**
     * RFC 6749 section 5.1 requires the scope to be returned when it differs
     * from the scope the client requested, and allows it otherwise. It is
     * returned whenever the token has scopes, so a client need not compare
     * them. The grammar of the parameter does not allow an empty value.
     *
     * @return array{scope?: string}
     */
    private function getScopeParam(
        #[SensitiveParameter]
        AccessTokenEntityInterface $accessToken
    ): array {
        $scopes = array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $accessToken->getScopes()
        );

        return $scopes === [] ? [] : ['scope' => implode(' ', $scopes)];
    }

    /**
     * The resources to store in the refresh token. A subclass that builds its
     * own refresh token payload must add them as `resources` unless the list is
     * empty. Otherwise a LogicException is thrown, because the next access token
     * would not be restricted.
     *
     * A custom grant may restrict the access token without handing over the
     * granted resources. The refresh token must not be wider then.
     *
     * @return list<non-empty-string>
     */
    protected function getRefreshTokenResources(): array
    {
        if ($this->grantedResources !== null) {
            return $this->grantedResources;
        }

        return $this->accessToken instanceof ResourceRestrictedTokenInterface ? $this->accessToken->getResources() : [];
    }

    /**
     * The member of the refresh token that holds the `acr` and `auth_time`, so
     * that they stay the same when the access token is renewed (RFC 9470,
     * section 6.1). A subclass that builds its own refresh token payload must
     * add it. Otherwise a LogicException is thrown, because the next access token
     * would not have them.
     *
     * @return array{authentication_context?: array{acr?: string, auth_time?: int}}
     */
    protected function getRefreshTokenAuthenticationContext(): array
    {
        return $this->accessToken instanceof AuthenticationContextAwareInterface
            ? $this->accessToken->getAuthenticationContext()?->toPayload() ?? []
            : [];
    }

    /**
     * The member of the refresh token that holds the `may_act` claim of the access token, so that the next access token
     * gets it too (RFC 8693, section 4.4). A subclass that builds its own refresh token payload must add it. Otherwise a
     * LogicException is thrown, because parties that the claim does not name could exchange the next access token.
     *
     * @return array{may_act?: array<array-key, mixed>}
     */
    protected function getRefreshTokenMayAct(): array
    {
        $mayAct = $this->accessToken instanceof MayActTokenInterface ? $this->accessToken->getMayAct() : null;

        return $mayAct === null ? [] : ['may_act' => $mayAct];
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException Also if this is a refresh token that lost its DPoP binding, its resources, its
     *                        authentication context or its `may_act` claim
     */
    protected function encrypt(string $unencryptedData): string
    {
        $payload = json_decode($unencryptedData, true);

        if (is_array($payload) && isset($payload['refresh_token_id'])) {
            $keyThumbprint = $this->getRefreshTokenBinding()['dpop_jkt'] ?? null;

            if ($keyThumbprint !== null && ($payload['dpop_jkt'] ?? null) !== $keyThumbprint) {
                throw new LogicException(
                    'The refresh token must be bound to the DPoP key. Add getRefreshTokenBinding() to its payload'
                );
            }

            $resources = $this->getRefreshTokenResources();

            if ($resources !== [] && ($payload['resources'] ?? []) !== $resources) {
                throw new LogicException(
                    'The refresh token must keep the resources of the grant. Add getRefreshTokenResources() to its'
                    . ' payload as `resources`'
                );
            }

            $authenticationContext = $this->getRefreshTokenAuthenticationContext();

            if (
                $authenticationContext !== []
                && AuthenticationContext::fromPayload($payload)?->toPayload() !== $authenticationContext
            ) {
                throw new LogicException(
                    'The refresh token must keep the authentication context. Add getRefreshTokenAuthenticationContext() to'
                    . ' its payload'
                );
            }

            if ($this->getRefreshTokenMayAct() !== [] && !isset($payload['may_act'])) {
                throw new LogicException(
                    'The refresh token must keep the `may_act` claim. Add getRefreshTokenMayAct() to its payload'
                );
            }
        }

        return parent::encrypt($unencryptedData);
    }

    /**
     * @return non-empty-string|null
     */
    private static function getKeyThumbprint(AccessTokenEntityInterface $accessToken): ?string
    {
        return $accessToken instanceof DPoPBoundTokenInterface ? $accessToken->getDPoPKeyThumbprint() : null;
    }

    /**
     * Get the token type that matches the binding of the access token. A subclass that builds its own response must use
     * it for the `token_type`.
     */
    protected function getTokenType(): string
    {
        return self::getKeyThumbprint($this->accessToken) === null ? 'Bearer' : 'DPoP';
    }

    /**
     * Get the member that binds the refresh token to the DPoP key. A subclass that builds its own refresh token payload
     * must add it.
     *
     * The refresh tokens of confidential clients are not bound. They are only of use to the authenticated client, which
     * can then change its key (RFC 9449, section 5).
     *
     * @return array{dpop_jkt?: non-empty-string}
     */
    protected function getRefreshTokenBinding(): array
    {
        return $this->dpopKeyThumbprint === null || $this->accessToken->getClient()->isConfidential()
            ? []
            : ['dpop_jkt' => $this->dpopKeyThumbprint];
    }

    /**
     * Add custom fields to your Bearer Token response here, then override
     * AuthorizationServer::getResponseType() to pull in your version of
     * this class rather than the default.
     *
     * @return array<array-key,mixed>
     */
    protected function getExtraParams(
        #[SensitiveParameter]
        AccessTokenEntityInterface $accessToken
    ): array {
        return [];
    }
}
