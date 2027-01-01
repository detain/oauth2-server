<?php

/**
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
use InvalidArgumentException;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\CodeChallengeVerifiers\CodeChallengeVerifierInterface;
use League\OAuth2\Server\CodeChallengeVerifiers\PlainVerifier;
use League\OAuth2\Server\CodeChallengeVerifiers\S256Verifier;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Metadata\AuthorizationEndpointMetadataInterface;
use League\OAuth2\Server\Repositories\AuthCodeClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenEvent;
use League\OAuth2\Server\RequestAuthCodeReusedEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use stdClass;

use function array_key_exists;
use function array_keys;
use function array_map;
use function count;
use function hash_algos;
use function implode;
use function in_array;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function preg_match;
use function property_exists;
use function sprintf;
use function strlen;

class AuthCodeGrant extends AbstractAuthorizeGrant implements AuthorizationEndpointMetadataInterface
{
    private bool $requireCodeChallengeForPublicClients = true;

    private bool $requireCodeChallengeForAllClients = false;

    /**
     * @var array<string, CodeChallengeVerifierInterface>
     */
    private array $codeChallengeVerifiers = [];

    /**
     * @throws Exception
     */
    public function __construct(
        AuthCodeRepositoryInterface $authCodeRepository,
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        private DateInterval $authCodeTTL
    ) {
        $this->setAuthCodeRepository($authCodeRepository);
        $this->setRefreshTokenRepository($refreshTokenRepository);
        $this->refreshTokenTTL = new DateInterval('P1M');

        if (in_array('sha256', hash_algos(), true)) {
            $s256Verifier = new S256Verifier();
            $this->codeChallengeVerifiers[$s256Verifier->getMethod()] = $s256Verifier;
        }

        $plainVerifier = new PlainVerifier();
        $this->codeChallengeVerifiers[$plainVerifier->getMethod()] = $plainVerifier;
    }

    /**
     * Disable the requirement for a code challenge for public clients.
     */
    public function disableRequireCodeChallengeForPublicClients(): void
    {
        $this->requireCodeChallengeForPublicClients = false;
    }

    /**
     * Require a code challenge for every client, including confidential ones.
     *
     * Authorization requests without a code challenge are rejected, and so are authorization codes that were issued
     * without one. This takes precedence over disableRequireCodeChallengeForPublicClients().
     *
     * @see https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
     */
    public function requireCodeChallengeForAllClients(): void
    {
        $this->requireCodeChallengeForAllClients = true;
    }

    /**
     * Stop accepting the `plain` code challenge method, which exposes the code verifier in the authorization request.
     *
     * RFC 7636 section 4.3 makes `plain` the default, so clients then have to send `code_challenge_method=S256`.
     * Authorization codes that were issued with a `plain` code challenge can no longer be redeemed.
     *
     * @see https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
     */
    public function disablePlainCodeChallengeMethod(): void
    {
        unset($this->codeChallengeVerifiers['plain']);
    }

    /**
     * Get the names of the code challenge methods that are currently accepted.
     *
     * @return list<string>
     */
    public function getCodeChallengeMethods(): array
    {
        return array_keys($this->codeChallengeVerifiers);
    }

    /**
     * Respond to an access token request.
     *
     * @throws OAuthServerException
     */
    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        $client = $this->validateClient($request);

        $encryptedAuthCode = $this->getRequestParameter('code', $request);

        if ($encryptedAuthCode === null) {
            throw OAuthServerException::invalidRequest('code');
        }

        if (strlen($encryptedAuthCode) > static::MAX_ENCRYPTED_LENGTH) {
            throw OAuthServerException::invalidGrant('Cannot validate the provided authorization code');
        }

        try {
            /** @var stdClass $authCodePayload Anything else is refused by the type of validateAuthorizationCode() */
            $authCodePayload = json_decode($this->decrypt($encryptedAuthCode));
        } catch (InvalidArgumentException $e) {
            throw OAuthServerException::invalidGrant('Cannot validate the provided authorization code');
        } catch (LogicException $e) {
            throw OAuthServerException::invalidRequest('code', 'Issue decrypting the authorization code', $e);
        }

        $this->validateAuthorizationCode($authCodePayload, $client, $request);

        $scopes = $this->scopeRepository->finalizeScopes(
            $this->validateScopes($authCodePayload->scopes),
            $this->getIdentifier(),
            $client,
            $authCodePayload->user_id,
            $authCodePayload->auth_code_id
        );

        // RFC 8707: the token request may narrow the authorized resources for this access token
        $authorizedResources = $this->extractAuthCodeResources($authCodePayload);
        $resources = $this->resolveResources(
            $request,
            $client,
            $authCodePayload->user_id,
            $scopes,
            $this->narrowResources($authorizedResources, $this->getRequestedResources($request))
        );
        $this->setGrantedResources($responseType, $authorizedResources === [] ? $resources : $authorizedResources);

        $authenticationContext = AuthenticationContext::fromPayload((array) $authCodePayload);

        if ($authenticationContext !== null) {
            $this->assertAuthenticationContextSupport($client, $scopes, $authCodePayload->user_id);
        }

        $newAccessToken = $this->createCheckedAccessToken(
            $accessTokenTTL,
            $client,
            $authCodePayload->user_id,
            $scopes,
            $resources,
            $authenticationContext
        );

        // Last, as it uses up the DPoP proof
        $this->assertTokenCanBeIssued($client, $scopes, $authCodePayload->user_id);

        // The whole request is known to be valid now, so the code can be used up
        $this->claimAuthCode($authCodePayload, $client, $request);

        // Issue and persist new access token
        $accessToken = $this->issueWithAuthenticationContext(
            $authenticationContext,
            fn () => $this->issueNewAccessToken(
                $newAccessToken,
                $accessTokenTTL,
                $client,
                $authCodePayload->user_id,
                $scopes,
                $resources
            )
        );
        $this->getEmitter()->emit(new RequestAccessTokenEvent(RequestEvent::ACCESS_TOKEN_ISSUED, $request, $accessToken));
        $responseType->setAccessToken($accessToken);

        // Issue and persist new refresh token if given
        $refreshToken = $this->issueRefreshToken($accessToken);

        if ($refreshToken !== null) {
            $this->getEmitter()->emit(new RequestRefreshTokenEvent(RequestEvent::REFRESH_TOKEN_ISSUED, $request, $refreshToken));
            $responseType->setRefreshToken($refreshToken);
        }

        // Revoke used auth code
        $this->authCodeRepository->revokeAuthCode($authCodePayload->auth_code_id);

        return $responseType;
    }

    /**
     * Use up the authorization code, if the repository can do that atomically.
     *
     * @throws OAuthServerException
     */
    private function claimAuthCode(
        stdClass $authCodePayload,
        ClientEntityInterface $client,
        ServerRequestInterface $request
    ): void {
        if (
            $this->authCodeRepository instanceof AuthCodeClaimRepositoryInterface
            && $this->authCodeRepository->claimAuthCode($authCodePayload->auth_code_id) === false
        ) {
            $this->reportAuthCodeReuse($authCodePayload, $client, $request);

            throw OAuthServerException::invalidGrant('Authorization code has been revoked');
        }
    }

    /**
     * Emit an event for a used authorization code, but only if the client, redirect URI and code verifier are right.
     *
     * Someone who only holds a leaked code must not be able to get the tokens of the real client revoked, so this does
     * not rely on the caller having checked the client, the redirect URI and the code verifier already.
     *
     * @see https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2
     * @see https://www.rfc-editor.org/rfc/rfc6749#section-10.5
     */
    private function reportAuthCodeReuse(
        stdClass $authCodePayload,
        ClientEntityInterface $client,
        ServerRequestInterface $request
    ): void {
        try {
            $codeVerifier = $this->getRequestParameter('code_verifier', $request);

            if (
                $authCodePayload->client_id !== $client->getIdentifier()
                || $authCodePayload->redirect_uri !== $this->getRequestParameter('redirect_uri', $request)
                || isset($authCodePayload->code_challenge) !== ($codeVerifier !== null)
            ) {
                return;
            }

            if ($codeVerifier !== null) {
                $this->validateCodeChallenge($authCodePayload, $codeVerifier);
            }
        } catch (OAuthServerException) {
            return;
        }

        $this->getEmitter()->emit(new RequestAuthCodeReusedEvent(
            RequestEvent::AUTH_CODE_REUSED,
            $request,
            $authCodePayload->auth_code_id,
            $client->getIdentifier(),
            isset($authCodePayload->user_id) ? (string) $authCodePayload->user_id : null
        ));
    }

    /**
     * The RFC 8707 resources stored in the auth code. Codes issued before
     * resource indicators were supported do not have the field.
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    private function extractAuthCodeResources(stdClass $authCodePayload): array
    {
        if (!property_exists($authCodePayload, 'resources')) {
            return [];
        }

        return $this->normalizeResources($authCodePayload->resources)
            ?? throw OAuthServerException::invalidGrant('Authorization code malformed');
    }

    private function validateCodeChallenge(stdClass $authCodePayload, ?string $codeVerifier): void
    {
        if ($codeVerifier === null) {
            throw OAuthServerException::invalidRequest('code_verifier');
        }

        // Validate code_verifier according to RFC-7636
        // @see: https://tools.ietf.org/html/rfc7636#section-4.1
        if (preg_match('/^[A-Za-z0-9-._~]{43,128}$/', $codeVerifier) !== 1) {
            throw OAuthServerException::invalidRequest(
                'code_verifier',
                'Code Verifier must follow the specifications of RFC-7636.'
            );
        }

        $codeChallengeMethod = $authCodePayload->code_challenge_method ?? null;

        // Without a method the code challenge can't be verified, so never accept the code verifier unchecked
        if (!is_string($codeChallengeMethod)) {
            throw OAuthServerException::invalidGrant('Authorization code has no code challenge method');
        }

        if (!isset($this->codeChallengeVerifiers[$codeChallengeMethod])) {
            if ($codeChallengeMethod === 'plain') {
                throw OAuthServerException::invalidGrant('The `plain` code challenge method is not accepted');
            }

            throw OAuthServerException::serverError(
                sprintf('Unsupported code challenge method `%s`', $codeChallengeMethod)
            );
        }

        if (
            !isset($authCodePayload->code_challenge) ||
            $this->codeChallengeVerifiers[$codeChallengeMethod]->verifyCodeChallenge(
                $codeVerifier,
                $authCodePayload->code_challenge
            ) === false
        ) {
            throw OAuthServerException::invalidGrant('Failed to verify `code_verifier`.');
        }
    }

    /**
     * Validate the authorization code.
     */
    private function validateAuthorizationCode(
        stdClass $authCodePayload,
        ClientEntityInterface $client,
        ServerRequestInterface $request
    ): void {
        if (!property_exists($authCodePayload, 'auth_code_id')) {
            throw OAuthServerException::invalidRequest('code', 'Authorization code malformed');
        }

        if ($this->isBoundToAnotherKey($authCodePayload->dpop_jkt ?? null)) {
            throw OAuthServerException::invalidGrant('Authorization code is bound to another DPoP key');
        }

        // Also covers codes that were issued before the policy was enabled
        if ($this->requireCodeChallengeForAllClients && !isset($authCodePayload->code_challenge)) {
            throw OAuthServerException::invalidGrant('Authorization code was issued without a code challenge');
        }

        if ($this->now()->getTimestamp() > $authCodePayload->expire_time) {
            throw OAuthServerException::invalidGrant('Authorization code has expired');
        }

        if ($authCodePayload->client_id !== $client->getIdentifier()) {
            throw OAuthServerException::invalidRequest('code', 'Authorization code was not issued to this client');
        }

        // The redirect URI is required in this request if it was specified
        // in the authorization request
        $redirectUri = $this->getRequestParameter('redirect_uri', $request);
        if ($authCodePayload->redirect_uri !== null && $redirectUri === null) {
            throw OAuthServerException::invalidRequest('redirect_uri');
        }

        // If a redirect URI has been provided ensure it matches the stored redirect URI
        if ($redirectUri !== null && $authCodePayload->redirect_uri !== $redirectUri) {
            throw OAuthServerException::invalidRequest('redirect_uri', 'Invalid redirect URI');
        }

        $codeVerifier = $this->getRequestParameter('code_verifier', $request);

        // If a code challenge isn't present but a code verifier is, reject the request to block PKCE downgrade attack
        if (!isset($authCodePayload->code_challenge) && $codeVerifier !== null) {
            throw OAuthServerException::invalidRequest(
                'code_challenge',
                'code_verifier received when no code_challenge is present'
            );
        }

        if (isset($authCodePayload->code_challenge)) {
            $this->validateCodeChallenge($authCodePayload, $codeVerifier);
        }

        // Repositories may use up the code or revoke its tokens here, so the request must be valid first
        if ($this->authCodeRepository->isAuthCodeRevoked($authCodePayload->auth_code_id) === true) {
            $this->reportAuthCodeReuse($authCodePayload, $client, $request);

            throw OAuthServerException::invalidGrant('Authorization code has been revoked');
        }
    }

    /**
     * Return the grant identifier that can be used in matching up requests.
     */
    public function getIdentifier(): string
    {
        return 'authorization_code';
    }

    /**
     * {@inheritdoc}
     */
    public function getSupportedResponseTypes(): array
    {
        return ['code'];
    }

    /**
     * {@inheritdoc}
     */
    public function getSupportedResponseModes(): array
    {
        return ['query'];
    }

    /**
     * {@inheritdoc}
     */
    public function getSupportedCodeChallengeMethods(): array
    {
        return $this->getCodeChallengeMethods();
    }

    /**
     * {@inheritdoc}
     */
    public function canRespondToAuthorizationRequest(ServerRequestInterface $request): bool
    {
        return $request->getQueryParams()['response_type'] === 'code';
    }

    /**
     * {@inheritdoc}
     */
    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        $clientId = $this->getQueryStringParameter('client_id', $request);

        if ($clientId === null) {
            throw OAuthServerException::invalidRequest('client_id');
        }

        $client = $this->getClientEntityOrFail($clientId, $request);

        $redirectUri = $this->getQueryStringParameter('redirect_uri', $request);

        if ($redirectUri !== null) {
            $this->validateRedirectUri($redirectUri, $client, $request);
        } elseif (
            $client->getRedirectUri() === '' ||
            (is_array($client->getRedirectUri()) && count($client->getRedirectUri()) !== 1)
        ) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidClient($request);
        }

        $stateParameter = $this->getQueryStringParameter('state', $request);

        $finalRedirectUri = $this->makeRedirectUri(
            $redirectUri ?? $this->getClientRedirectUri($client),
            $this->withIssuer($stateParameter !== null ? ['state' => $stateParameter] : [])
        );

        $scopes = $this->validateScopes(
            $this->getQueryStringParameter('scope', $request, $this->defaultScope),
            $finalRedirectUri
        );

        $authorizationRequest = $this->createAuthorizationRequest();
        $authorizationRequest->setGrantTypeId($this->getIdentifier());
        $authorizationRequest->setClient($client);
        $authorizationRequest->setRedirectUri($redirectUri);

        $this->applyResourcesToAuthorizationRequest(
            $authorizationRequest,
            $request,
            $client,
            $scopes,
            RequestEvent::AUTHORIZATION_RESOURCES_RESOLVING,
            $finalRedirectUri
        );

        if ($stateParameter !== null) {
            $authorizationRequest->setState($stateParameter);
        }

        $authorizationRequest->setScopes($scopes);
        $this->applyAuthenticationRequirements($authorizationRequest, $request, $finalRedirectUri);

        $this->applyDPoPKeyThumbprint(
            $authorizationRequest,
            $request,
            $finalRedirectUri
        );

        $codeChallenge = $this->getQueryStringParameter('code_challenge', $request);

        if ($codeChallenge !== null) {
            $codeChallengeMethod = $this->getQueryStringParameter('code_challenge_method', $request, 'plain');

            if ($codeChallengeMethod === null) {
                throw OAuthServerException::invalidRequest(
                    'code_challenge_method',
                    'Code challenge method must be provided when `code_challenge` is set.'
                )->withRedirectUri($finalRedirectUri);
            }

            if (array_key_exists($codeChallengeMethod, $this->codeChallengeVerifiers) === false) {
                throw OAuthServerException::invalidRequest(
                    'code_challenge_method',
                    'Code challenge method must be one of ' . implode(', ', array_map(
                        function ($method) {
                            return '`' . $method . '`';
                        },
                        array_keys($this->codeChallengeVerifiers)
                    ))
                )->withRedirectUri($finalRedirectUri);
            }

            // Validate code_challenge according to RFC-7636
            // @see: https://tools.ietf.org/html/rfc7636#section-4.2
            if (preg_match('/^[A-Za-z0-9-._~]{43,128}$/', $codeChallenge) !== 1) {
                throw OAuthServerException::invalidRequest(
                    'code_challenge',
                    'Code challenge must follow the specifications of RFC-7636.'
                )->withRedirectUri($finalRedirectUri);
            }

            $authorizationRequest->setCodeChallenge($codeChallenge);
            $authorizationRequest->setCodeChallengeMethod($codeChallengeMethod);
        } elseif ($this->requireCodeChallengeForAllClients) {
            throw OAuthServerException::invalidRequest(
                'code_challenge',
                'Code challenge must be provided'
            )->withRedirectUri($finalRedirectUri);
        } elseif ($this->requireCodeChallengeForPublicClients && !$client->isConfidential()) {
            throw OAuthServerException::invalidRequest(
                'code_challenge',
                'Code challenge must be provided for public clients'
            )->withRedirectUri($finalRedirectUri);
        }

        return $authorizationRequest;
    }

    /**
     * {@inheritdoc}
     */
    public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
    {
        $authenticationContext = $this->getVerifiedAuthenticationContext($authorizationRequest);

        if ($authorizationRequest->getUser() instanceof UserEntityInterface === false) {
            throw new LogicException('An instance of UserEntityInterface should be set on the AuthorizationRequest');
        }

        $finalRedirectUri = $authorizationRequest->getRedirectUri()
                          ?? $this->getClientRedirectUri($authorizationRequest->getClient());

        // The user approved the client, redirect them back with an auth code
        if ($authorizationRequest->isAuthorizationApproved() === true) {
            $resources = $this->getAuthorizedResources($authorizationRequest);

            $authCode = $this->issueAuthCode(
                $this->authCodeTTL,
                $authorizationRequest->getClient(),
                $authorizationRequest->getUser()->getIdentifier(),
                $authorizationRequest->getRedirectUri(),
                $authorizationRequest->getScopes()
            );

            $payload = [
                'client_id'             => $authCode->getClient()->getIdentifier(),
                'redirect_uri'          => $authCode->getRedirectUri(),
                'auth_code_id'          => $authCode->getIdentifier(),
                'scopes'                => $authCode->getScopes(),
                'user_id'               => $authCode->getUserIdentifier(),
                'expire_time'           => $this->now()->add($this->authCodeTTL)->getTimestamp(),
                'code_challenge'        => $authorizationRequest->getCodeChallenge(),
                'code_challenge_method' => $authorizationRequest->getCodeChallengeMethod(),
                'resources'             => $resources,
                ...$authenticationContext?->toPayload() ?? [],
                ...$this->getAuthCodeBinding($authorizationRequest),
            ];

            $jsonPayload = json_encode($payload);

            if ($jsonPayload === false) {
                throw new LogicException('An error was encountered when JSON encoding the authorization request response');
            }

            $response = new RedirectResponse();
            $response->setRedirectUri(
                $this->makeRedirectUri(
                    $finalRedirectUri,
                    $this->withIssuer([
                        'code'  => $this->encrypt($jsonPayload),
                        'state' => $authorizationRequest->getState(),
                    ])
                )
            );

            return $response;
        }

        // The user denied the client, redirect them back with an error
        throw OAuthServerException::accessDenied(
            'The user denied the request',
            $this->makeRedirectUri(
                $finalRedirectUri,
                $this->withIssuer([
                    'state' => $authorizationRequest->getState(),
                ])
            )
        );
    }
}
