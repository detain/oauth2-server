<?php

/**
 * OAuth 2.0 Refresh token grant.
 *
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Grant;

use DateInterval;
use Exception;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\RefreshTokenClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenEvent;
use League\OAuth2\Server\RequestRefreshTokenReusedEvent;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

use function array_key_exists;
use function implode;
use function in_array;
use function is_array;
use function strlen;

/**
 * Refresh token grant.
 */
class RefreshTokenGrant extends AbstractGrant
{
    /**
     * The `may_act` claim of the refresh token that is being used. See {@see prepareAccessToken()}
     *
     * @var array<array-key, mixed>|null
     */
    private ?array $mayAct = null;

    public function __construct(RefreshTokenRepositoryInterface $refreshTokenRepository)
    {
        $this->setRefreshTokenRepository($refreshTokenRepository);

        $this->refreshTokenTTL = new DateInterval('P1M');
    }

    /**
     * {@inheritdoc}
     */
    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        // Validate request
        $client = $this->validateClient($request);
        $oldRefreshToken = $this->validateOldRefreshToken($request, $client->getIdentifier());

        // Checked again in case validateOldRefreshToken() has been overridden
        $this->assertRefreshTokenKey($oldRefreshToken);

        $scopes = $this->validateScopes(
            $this->getRequestParameter(
                'scope',
                $request,
                implode(self::SCOPE_DELIMITER_STRING, $oldRefreshToken['scopes'])
            )
        );

        // The OAuth spec says that a refreshed access token can have the original scopes or fewer so ensure
        // the request doesn't include any new scopes
        foreach ($scopes as $scope) {
            if (in_array($scope->getIdentifier(), $oldRefreshToken['scopes'], true) === false) {
                throw OAuthServerException::invalidScope($scope->getIdentifier());
            }
        }

        $userId = $oldRefreshToken['user_id'];
        if (is_int($userId)) {
            $userId = (string) $userId;
        }

        $scopes = $this->scopeRepository->finalizeScopes($scopes, $this->getIdentifier(), $client, $userId);

        // RFC 8707 section 2.2: the request may narrow the resources for this access token, the new refresh token
        // stays bound to the full original grant
        $grantedResources = $this->extractRefreshTokenResources($oldRefreshToken);
        $resources = $this->resolveResources(
            $request,
            $client,
            $userId,
            $scopes,
            $this->narrowResources($grantedResources, $this->getRequestedResources($request))
        );
        $this->setGrantedResources($responseType, $grantedResources === [] ? $resources : $grantedResources);

        // The user has not authenticated again, so the values of the original authentication remain (RFC 9470, section 6.1)
        $authenticationContext = AuthenticationContext::fromPayload($oldRefreshToken);

        if ($authenticationContext !== null) {
            $this->assertAuthenticationContextSupport($client, $scopes, $userId);
        }

        $this->mayAct = $this->extractMayAct($oldRefreshToken);

        // Find out now if the access token cannot be issued, or the client would lose its old tokens
        $newAccessToken = $this->createCheckedAccessToken($accessTokenTTL, $client, $userId, $scopes, $resources, $authenticationContext);

        if ($this->mayAct !== null) {
            $this->requireMayActSupport($newAccessToken);
        }

        // Last, as it uses up the DPoP proof
        $this->assertTokenCanBeIssued($client, $scopes, $userId);

        // Use up the old refresh token, if the repository can do that atomically
        if (
            $this->revokeRefreshTokens
            && $this->refreshTokenRepository instanceof RefreshTokenClaimRepositoryInterface
            && $this->refreshTokenRepository->claimRefreshToken($oldRefreshToken['refresh_token_id']) === false
        ) {
            $this->reportRefreshTokenReuse($oldRefreshToken, $request);

            throw OAuthServerException::invalidRefreshToken('Token has been revoked');
        }

        // Expire old tokens
        $this->accessTokenRepository->revokeAccessToken($oldRefreshToken['access_token_id']);
        if ($this->revokeRefreshTokens) {
            $this->refreshTokenRepository->revokeRefreshToken($oldRefreshToken['refresh_token_id']);
        }

        // Issue and persist new access token
        $accessToken = $this->issueWithAuthenticationContext(
            $authenticationContext,
            fn () => $this->issueNewAccessToken($newAccessToken, $accessTokenTTL, $client, $userId, $scopes, $resources)
        );
        $this->assertMayActIsKept($accessToken);
        $this->getEmitter()->emit(new RequestAccessTokenEvent(RequestEvent::ACCESS_TOKEN_ISSUED, $request, $accessToken));
        $responseType->setAccessToken($accessToken);

        // The new refresh token must keep its original scopes, even if the access token has fewer
        $refreshToken = $this->issueRefreshTokenWithScopes($accessToken, $oldRefreshToken['scopes']);

        if ($refreshToken !== null) {
            $this->getEmitter()->emit(new RequestRefreshTokenEvent(RequestEvent::REFRESH_TOKEN_ISSUED, $request, $refreshToken));
            $responseType->setRefreshToken($refreshToken);
        }

        // Without rotation the old token is still valid, and the client can go on refreshing with it, unless the policy
        // refuses it. It has the same scopes as the new one, so if that was issued, the policy allows the old one too.
        if (
            !$this->revokeRefreshTokens
            && $refreshToken === null
            && $this->isRefreshTokenAllowed($accessToken, $oldRefreshToken['scopes']) === false
        ) {
            $this->endSession($oldRefreshToken['refresh_token_id'], $accessToken);
        }

        return $responseType;
    }

    /**
     * The RFC 8707 resources of the original grant. Unrestricted refresh
     * tokens, and those issued before resource indicators were supported, do
     * not have the field.
     *
     * @param array<string, mixed> $refreshTokenData
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    private function extractRefreshTokenResources(
        #[SensitiveParameter]
        array $refreshTokenData
    ): array {
        if (!array_key_exists('resources', $refreshTokenData)) {
            return [];
        }

        return $this->normalizeResources($refreshTokenData['resources'])
            ?? throw OAuthServerException::invalidRefreshToken('Refresh token malformed');
    }

    /**
     * @param array<string, mixed> $refreshTokenData
     *
     * @throws OAuthServerException
     *
     * @return array<array-key, mixed>|null
     */
    private function extractMayAct(array $refreshTokenData): ?array
    {
        $mayAct = $refreshTokenData['may_act'] ?? null;

        return $mayAct === null || is_array($mayAct)
            ? $mayAct
            : throw OAuthServerException::invalidRefreshToken('Refresh token malformed');
    }

    /**
     * @throws LogicException
     */
    private function assertMayActIsKept(AccessTokenEntityInterface $accessToken): void
    {
        if ($this->mayAct !== null && $this->requireMayActSupport($accessToken)->getMayAct() === null) {
            throw new LogicException(
                'The access token lost the `may_act` claim. An override of issueAccessToken() or prepareAccessToken() must'
                . ' call the parent method'
            );
        }
    }

    /**
     * {@inheritdoc}
     *
     * The new access token keeps the `may_act` claim (RFC 8693, section 4.4). Without it, parties that the claim does not
     * name could exchange the token. An application that wants another claim after a refresh can set it in an override.
     *
     * @throws LogicException When the access token entity does not support the claim
     */
    protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
    {
        parent::prepareAccessToken($accessToken);

        if ($this->mayAct !== null) {
            $this->requireMayActSupport($accessToken)->setMayAct($this->mayAct);
        }
    }

    private function requireMayActSupport(AccessTokenEntityInterface $accessToken): MayActTokenInterface
    {
        return $accessToken instanceof MayActTokenInterface ? $accessToken : throw new LogicException(
            'The access token entity must implement ' . MayActTokenInterface::class
            . ' to keep the `may_act` claim of the refresh token'
        );
    }

    /**
     * @throws OAuthServerException
     *
     * @return array<string, mixed>
     */
    protected function validateOldRefreshToken(ServerRequestInterface $request, string $clientId): array
    {
        $encryptedRefreshToken = $this->getRequestParameter('refresh_token', $request)
            ?? throw OAuthServerException::invalidRequest('refresh_token');

        if (strlen($encryptedRefreshToken) > static::MAX_ENCRYPTED_LENGTH) {
            throw OAuthServerException::invalidRefreshToken('Cannot decrypt the refresh token');
        }

        // Validate refresh token
        try {
            $refreshToken = $this->decrypt($encryptedRefreshToken);
        } catch (OAuthServerException $e) {
            // Bound to another DPoP key
            throw $e;
        } catch (Exception $e) {
            throw OAuthServerException::invalidRefreshToken('Cannot decrypt the refresh token', $e);
        }

        $refreshTokenData = $this->decodeRefreshTokenPayload($refreshToken);

        if ($refreshTokenData['client_id'] !== $clientId) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::REFRESH_TOKEN_CLIENT_FAILED, $request));
            throw OAuthServerException::invalidRefreshToken('Token is not linked to client');
        }

        if ($refreshTokenData['expire_time'] < $this->now()->getTimestamp()) {
            throw OAuthServerException::invalidRefreshToken('Token has expired');
        }

        $this->assertRefreshTokenKey($refreshTokenData);

        if ($this->refreshTokenRepository->isRefreshTokenRevoked($refreshTokenData['refresh_token_id']) === true) {
            $this->reportRefreshTokenReuse($refreshTokenData, $request);

            throw OAuthServerException::invalidRefreshToken('Token has been revoked');
        }

        return $refreshTokenData;
    }

    /**
     * Emit an event for a used refresh token that was presented by the client it was issued to.
     *
     * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
     *
     * @param array<string, mixed> $refreshTokenData
     */
    private function reportRefreshTokenReuse(array $refreshTokenData, ServerRequestInterface $request): void
    {
        $this->getEmitter()->emit(new RequestRefreshTokenReusedEvent(
            RequestEvent::REFRESH_TOKEN_REUSED,
            $request,
            $refreshTokenData['refresh_token_id'],
            $refreshTokenData['access_token_id'],
            $refreshTokenData['client_id'],
            isset($refreshTokenData['user_id']) ? (string) $refreshTokenData['user_id'] : null
        ));
    }

    /**
     * Revoke a refresh token that is not rotated, so that the access token that was just issued is the last one.
     *
     * Of several requests that use the refresh token at the same time, only one may get this last access token, if the
     * repository can tell them apart. The others did nothing wrong without rotation, so this is not reported as reuse.
     *
     * @throws OAuthServerException
     */
    private function endSession(string $refreshTokenId, AccessTokenEntityInterface $accessToken): void
    {
        if (
            $this->refreshTokenRepository instanceof RefreshTokenClaimRepositoryInterface
            && $this->refreshTokenRepository->claimRefreshToken($refreshTokenId) === false
        ) {
            $this->accessTokenRepository->revokeAccessToken($accessToken->getIdentifier());

            throw OAuthServerException::invalidRefreshToken('Token has been revoked');
        }

        $this->refreshTokenRepository->revokeRefreshToken($refreshTokenId);
    }

    /**
     * @param array<string, mixed> $refreshTokenData
     *
     * @throws OAuthServerException
     */
    private function assertRefreshTokenKey(array $refreshTokenData): void
    {
        if ($this->isBoundToAnotherKey($refreshTokenData['dpop_jkt'] ?? null)) {
            throw OAuthServerException::invalidRefreshToken('Token is bound to another DPoP key');
        }
    }

    /**
     * {@inheritdoc}
     */
    public function getIdentifier(): string
    {
        return 'refresh_token';
    }
}
