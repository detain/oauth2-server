<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use Closure;
use DateInterval;
use Defuse\Crypto\Key;
use Error;
use InvalidArgumentException;
use League\OAuth2\Server\ClientAssertion\ClientAssertionAwareInterface;
use League\OAuth2\Server\ClientAssertion\ClientAssertionValidator;
use League\OAuth2\Server\DPoP\DPoPProof;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\DPoPClientEntityInterface;
use League\OAuth2\Server\Entities\PushedAuthorizationRequestClientInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractAuthorizeGrant;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Grant\DPoPGrantTypeInterface;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Handlers\PushedAuthorizationRequestHandler;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\PushedAuthorizationRequestRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthenticationRequirementsAwareInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\DPoPAuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\PushedAuthorizationRequestAwareInterface;
use League\OAuth2\Server\ResponseTypes\AbstractResponseType;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\DPoPResponseTypeInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

use function array_map;
use function in_array;
use function is_array;
use function is_string;
use function json_decode;
use function strcasecmp;

class AuthorizationServer implements ClockAwareInterface, EmitterAwareInterface
{
    use ClockAwareTrait {
        setClock as private setOwnClock;
    }
    use EmitterAwarePolyfill;
    use ErrorHintTrait;

    /**
     * @var GrantTypeInterface[]
     */
    protected array $enabledGrantTypes = [];

    /**
     * @var DateInterval[]
     */
    protected array $grantTypeAccessTokenTTL = [];

    protected CryptKeyInterface $privateKey;

    protected CryptKeyInterface $publicKey;

    protected ResponseTypeInterface $responseType;

    private string|Key $encryptionKey;

    private string $defaultScope = '';

    private bool $revokeRefreshTokens = true;

    private ?PushedAuthorizationRequestHandler $pushedAuthorizationRequestHandler = null;

    private bool $requirePushedAuthorizationRequests = false;

    private ?DPoPProofValidator $dpopProofValidator = null;

    private bool $dpopRequired = false;

    private ?ClientAssertionValidator $clientAssertionValidator = null;

    private bool $seeOtherRedirects = false;

    private bool $resourceRequired = false;

    /**
     * @var array<Key|string>
     */
    private array $previousEncryptionKeys = [];

    /**
     * New server instance
     */
    public function __construct(
        private ClientRepositoryInterface $clientRepository,
        private AccessTokenRepositoryInterface $accessTokenRepository,
        private ScopeRepositoryInterface $scopeRepository,
        #[SensitiveParameter]
        CryptKeyInterface|string $privateKey,
        #[SensitiveParameter]
        Key|string $encryptionKey,
        ResponseTypeInterface|null $responseType = null
    ) {
        if ($privateKey instanceof CryptKeyInterface === false) {
            $privateKey = new CryptKey($privateKey);
        }

        // Otherwise an unusable key would only be noticed after the first access token was stored
        JwtKey::assertCanSign($privateKey);

        $this->privateKey = $privateKey;
        $this->encryptionKey = $encryptionKey;

        if ($responseType === null) {
            $responseType = new BearerTokenResponse();
        } else {
            $responseType = clone $responseType;
        }

        $this->responseType = $responseType;
    }

    /**
     * Enable a grant type on the server
     */
    public function enableGrantType(GrantTypeInterface $grantType, DateInterval|null $accessTokenTTL = null): void
    {
        if ($accessTokenTTL === null) {
            $accessTokenTTL = new DateInterval('PT1H');
        }

        if ($this->clientAssertionValidator !== null) {
            $this->passClientAssertionValidator($grantType, $this->clientAssertionValidator);
        }

        if ($this->resourceRequired) {
            self::passResourceRequirement($grantType);
        }

        $grantType->setAccessTokenRepository($this->accessTokenRepository);
        $grantType->setClientRepository($this->clientRepository);
        $grantType->setScopeRepository($this->scopeRepository);
        $grantType->setDefaultScope($this->defaultScope);
        $grantType->setPrivateKey($this->privateKey);
        $grantType->setEmitter($this->getEmitter());
        $grantType->setEncryptionKey($this->encryptionKey);
        $this->shareClockWith($grantType);

        if ($this->previousEncryptionKeys !== []) {
            $this->passPreviousEncryptionKeys($grantType);
        }

        $grantType->revokeRefreshTokens($this->revokeRefreshTokens);

        $this->enabledGrantTypes[$grantType->getIdentifier()] = $grantType;
        $this->grantTypeAccessTokenTTL[$grantType->getIdentifier()] = $accessTokenTTL;
    }

    /**
     * Get the enabled grant types, indexed by their identifier
     *
     * @return GrantTypeInterface[]
     */
    public function getEnabledGrantTypes(): array
    {
        return $this->enabledGrantTypes;
    }

    /**
     * Accept pushed authorization requests (RFC 9126)
     *
     * @param DateInterval|null $requestUriTTL How long a request URI can be used to open the authorization page, 5
     *                                         minutes by default. If users have to log in before
     *                                         validateAuthorizationRequest() is called, or if it is called again
     *                                         afterwards, this includes the time that takes. Requests have to be
     *                                         completed within another hour.
     *
     * @throws InvalidArgumentException If the lifetime is shorter than a second
     */
    public function enablePushedAuthorizationRequests(
        PushedAuthorizationRequestRepositoryInterface $repository,
        ?DateInterval $requestUriTTL = null
    ): void {
        $this->pushedAuthorizationRequestHandler = new PushedAuthorizationRequestHandler(
            $repository,
            $requestUriTTL ?? new DateInterval('PT5M')
        );
        $this->shareClockWith($this->pushedAuthorizationRequestHandler);
    }

    /**
     * Refuse authorization requests that were not pushed, for all clients
     *
     * To require it for some clients only, implement PushedAuthorizationRequestClientInterface on the client entity.
     */
    public function requirePushedAuthorizationRequests(bool $require = true): void
    {
        $this->requirePushedAuthorizationRequests = $require;
    }

    /**
     * Whether pushed authorization requests are accepted
     */
    public function supportsPushedAuthorizationRequests(): bool
    {
        return $this->pushedAuthorizationRequestHandler !== null;
    }

    /**
     * Whether all clients have to push their authorization requests
     */
    public function requiresPushedAuthorizationRequests(): bool
    {
        return $this->requirePushedAuthorizationRequests;
    }

    /**
     * Respond to a pushed authorization request (RFC 9126)
     *
     * The exceptions never contain a redirect: always return their response to the client.
     *
     * Limit the rate of this endpoint. Each request stores up to 64 KiB, and a public client is only identified, so anyone
     * who knows its identifier can send them.
     *
     * @throws OAuthServerException
     */
    public function respondToPushedAuthorizationRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        return $this->handleErrors(fn (): ResponseInterface => $this->pushAuthorizationRequest($request, $response));
    }

    /**
     * @throws OAuthServerException
     */
    private function pushAuthorizationRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $handler = $this->getPushedAuthorizationRequestHandler();
        $dpopProof = $request->hasHeader('DPoP') ? $this->checkDPoPProof($request) : null;

        // A proof has the same effect as the `dpop_jkt` parameter (RFC 9449, section 10.1)
        if ($dpopProof !== null) {
            $parameters = (array) $request->getParsedBody();

            if (!in_array($parameters['dpop_jkt'] ?? '', ['', $dpopProof->keyThumbprint], true)) {
                throw OAuthServerException::invalidRequest('dpop_jkt', 'The DPoP proof was made with another key');
            }

            $request = $request->withParsedBody([...$parameters, 'dpop_jkt' => $dpopProof->keyThumbprint]);
        }

        $claimProof = $dpopProof === null ? null : $this->createDPoPProofClaim($dpopProof);

        $response = $handler->respondToRequest(
            $request,
            $response,
            // A grant that does not support DPoP only matters if the request is for it, which is checked below
            array_map(
                fn (GrantTypeInterface $grantType): GrantTypeInterface => $grantType instanceof DPoPGrantTypeInterface
                    ? $this->withDPoP($grantType)
                    : $grantType,
                $this->enabledGrantTypes
            ),
            function (
                GrantTypeInterface $grantType,
                ServerRequestInterface $authorizationHttpRequest,
                AuthorizationRequestInterface $authRequest
            ) use ($claimProof): void {
                // Find out now rather than when the user arrives
                $this->assertDPoPParameterIsKept($authorizationHttpRequest, $authRequest);
                $this->assertDPoPClientIsSupported($grantType, $authRequest);
                $this->withDPoP($grantType, self::getDPoPKeyThumbprint($authRequest));

                if ($claimProof !== null) {
                    $claimProof();
                }
            }
        );

        return $dpopProof === null ? $response : $this->addDPoPNonce($response, $dpopProof);
    }

    /**
     * Get the authorization request with the parameters that the client pushed
     *
     * Use this to read parameters that are not part of the AuthorizationRequest, such as `prompt` or `login_hint`.
     * Parameters in the query of a request with a `request_uri` are not authentic and must be ignored. A request without
     * a `request_uri` is returned unchanged. The result can be passed to validateAuthorizationRequest().
     *
     * @throws OAuthServerException
     */
    public function resolvePushedAuthorizationRequest(ServerRequestInterface $request): ServerRequestInterface
    {
        return $this->handleErrors(
            fn (): ServerRequestInterface => $this->pushedAuthorizationRequestHandler?->restoreRequest($request) ?? $request
        );
    }

    /**
     * Validate an authorization request
     *
     * If the request was pushed (RFC 9126), this can be called repeatedly until the request URI expires. The request URI
     * is used up by completeAuthorizationRequest().
     *
     * @throws OAuthServerException
     */
    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        return $this->handleErrors(fn (): AuthorizationRequestInterface => $this->createAuthorizationRequest($request));
    }

    /**
     * @throws OAuthServerException
     */
    private function createAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        $request = $this->resolvePushedAuthorizationRequest($request);
        $pushedRequestUri = PushedAuthorizationRequestHandler::getRequestUri($request);

        if ($pushedRequestUri === null && $this->requirePushedAuthorizationRequests) {
            throw $this->pushedAuthorizationRequestRequired();
        }

        if (!isset($request->getQueryParams()['response_type'])) {
            throw OAuthServerException::invalidRequest('response_type');
        }

        foreach ($this->enabledGrantTypes as $grantType) {
            if ($grantType->canRespondToAuthorizationRequest($request)) {
                RepeatedParameters::refuseInQuery($request, self::getRepeatableParameters($grantType));
                $authRequest = $this->withDPoP($grantType)->validateAuthorizationRequest($request);
                $this->assertDPoPParameterIsKept($request, $authRequest);
                $this->assertDPoPClientIsSupported($grantType, $authRequest);

                if ($pushedRequestUri !== null) {
                    PushedAuthorizationRequestHandler::requireRequestUriSupport($authRequest)
                        ->setPushedRequestUri($pushedRequestUri);
                } elseif ($this->clientRequiresPushedAuthorizationRequests($authRequest)) {
                    throw $this->pushedAuthorizationRequestRequired();
                }

                return $authRequest;
            }
        }

        throw OAuthServerException::unsupportedResponseType();
    }

    /**
     * Complete an authorization request
     *
     * This uses up the request URI of a pushed authorization request, whether the user approved or denied the request. It
     * is used up before anything is issued and stays used if completing the request fails after that, so the client then
     * has to push a new one. Only a missing user or authentication context, and a grant type that is not enabled or does
     * not support DPoP although the request needs it, are found out before.
     *
     * @throws OAuthServerException
     */
    public function completeAuthorizationRequest(
        AuthorizationRequestInterface $authRequest,
        ResponseInterface $response
    ): ResponseInterface {
        return $this->handleErrors(fn (): ResponseInterface => $this->createAuthorizationResponse($authRequest, $response));
    }

    /**
     * @throws OAuthServerException
     */
    private function createAuthorizationResponse(
        AuthorizationRequestInterface $authRequest,
        ResponseInterface $response
    ): ResponseInterface {
        $pushedRequestUri = $authRequest instanceof PushedAuthorizationRequestAwareInterface
            ? $authRequest->getPushedRequestUri()
            : null;

        if ($pushedRequestUri !== null) {
            $this->assertCanBeCompleted($authRequest);
        } elseif (
            // Also checked here, in case the application lost the request URI between the two steps
            $this->requirePushedAuthorizationRequests
            || $this->clientRequiresPushedAuthorizationRequests($authRequest)
        ) {
            throw $this->pushedAuthorizationRequestRequired();
        }

        $grantType = $this->enabledGrantTypes[$authRequest->getGrantTypeId()];
        $this->assertDPoPClientIsSupported($grantType, $authRequest);
        $grantType = $this->withDPoP($grantType, self::getDPoPKeyThumbprint($authRequest));
        // A copy, see respondToAccessTokenRequest()
        $grantType = $grantType instanceof AbstractAuthorizeGrant
            ? $grantType->withAuthorizationRequest($authRequest)
            : clone $grantType;

        if ($pushedRequestUri !== null) {
            $this->getPushedAuthorizationRequestHandler()->claimRequestUri($pushedRequestUri);
        }

        $response = $grantType
            ->completeAuthorizationRequest($authRequest)
            ->generateHttpResponse($response);

        return $this->seeOtherRedirects && $response->getStatusCode() === 302 ? $response->withStatus(303) : $response;
    }

    /**
     * Respond to device authorization request
     *
     * @throws OAuthServerException
     */
    public function respondToDeviceAuthorizationRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        return $this->handleErrors(fn (): ResponseInterface => $this->createDeviceAuthorizationResponse($request, $response));
    }

    /**
     * @throws OAuthServerException
     */
    private function createDeviceAuthorizationResponse(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        foreach ($this->enabledGrantTypes as $grantType) {
            if ($grantType->canRespondToDeviceAuthorizationRequest($request)) {
                RepeatedParameters::refuseInBody($request, self::getRepeatableParameters($grantType));

                return $grantType
                    ->respondToDeviceAuthorizationRequest($request)
                    ->generateHttpResponse($response);
            }
        }

        throw OAuthServerException::unsupportedGrantType();
    }

    /**
     * Complete a device authorization request
     */
    public function completeDeviceAuthorizationRequest(string $deviceCode, string $userId, bool $userApproved): void
    {
        $this->handleErrors(
            function () use ($deviceCode, $userId, $userApproved): void {
                $this->enabledGrantTypes['urn:ietf:params:oauth:grant-type:device_code']
                    ->completeDeviceAuthorizationRequest($deviceCode, $userId, $userApproved);
            }
        );
    }

    /**
     * Return an access token response.
     *
     * @throws OAuthServerException
     */
    public function respondToAccessTokenRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        return $this->handleErrors(fn (): ResponseInterface => $this->createAccessTokenResponse($request, $response));
    }

    /**
     * @throws OAuthServerException
     */
    private function createAccessTokenResponse(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        foreach ($this->enabledGrantTypes as $grantType) {
            if (!$grantType->canRespondToAccessTokenRequest($request)) {
                continue;
            }

            RepeatedParameters::refuseInBody($request, self::getRepeatableParameters($grantType));

            // Grants keep state while they issue a token. In a server that handles several requests at the same time in one
            // process, for example with fibers, it must not end up in the token of another request.
            $grantType = clone $grantType;

            $responseType = $this->getResponseType();

            // The grant calculates when the token expires, so its clock has to tell how long that is from now
            if ($grantType instanceof AbstractGrant) {
                $grantType->shareClockWith($responseType);
            }

            $accessTokenTTL = $this->grantTypeAccessTokenTTL[$grantType->getIdentifier()];
            $dpopProof = $this->checkDPoPProof($request);

            if ($dpopProof === null) {
                return $grantType
                    ->respondToAccessTokenRequest($request, $responseType, $accessTokenTTL)
                    ->generateHttpResponse($response);
            }

            $claimProof = $this->createDPoPProofClaim($dpopProof);
            $grantType = $this->withDPoP($grantType, $dpopProof->keyThumbprint, $claimProof);
            $this->setDPoPKeyThumbprint($responseType, $dpopProof);
            $tokenResponse = $grantType->respondToAccessTokenRequest($request, $responseType, $accessTokenTTL);

            // In case the grant has not done it. A proof must never be accepted without this
            $claimProof();

            $response = $tokenResponse->generateHttpResponse($response);
            $this->assertDPoPTokenType($response);

            return $this->addDPoPNonce($response, $dpopProof);
        }

        throw OAuthServerException::unsupportedGrantType();
    }

    /**
     * @return list<string>
     */
    private static function getRepeatableParameters(GrantTypeInterface $grantType): array
    {
        return $grantType instanceof AbstractGrant ? $grantType->getRepeatableParameters() : ['resource'];
    }

    /**
     * Apply the options for error responses to everything that is thrown.
     *
     * @template T
     *
     * @param Closure(): T $operation
     *
     * @return T
     *
     * @throws OAuthServerException
     */
    private function handleErrors(Closure $operation): mixed
    {
        try {
            return $operation();
        } catch (OAuthServerException $exception) {
            throw $this->applyErrorHintOption(
                $this->seeOtherRedirects ? $exception->withRedirectStatusCode(303) : $exception
            );
        }
    }

    /**
     * Redirect to the client with the status code 303 instead of 302, both with a code and with an error.
     *
     * The user usually arrives from a form for the login or the approval. Only 303 is certain to make the browser drop
     * the form, which must not be sent to the client (RFC 9700, section 4.12).
     */
    public function useSeeOtherRedirects(): void
    {
        $this->seeOtherRedirects = true;
    }

    /**
     * @throws LogicException If pushed authorization requests are not enabled
     */
    private function getPushedAuthorizationRequestHandler(): PushedAuthorizationRequestHandler
    {
        return $this->pushedAuthorizationRequestHandler
            ?? throw new LogicException('Call enablePushedAuthorizationRequests() to use pushed authorization requests');
    }

    /**
     * Find mistakes of the application before the request URI is used up, so that it can complete the request again.
     *
     * @throws LogicException
     */
    private function assertCanBeCompleted(AuthorizationRequestInterface $authRequest): void
    {
        if (!isset($this->enabledGrantTypes[$authRequest->getGrantTypeId()])) {
            throw new LogicException('The grant type of the authorization request is not enabled');
        }

        if ($authRequest instanceof AuthenticationRequirementsAwareInterface) {
            $requirements = $authRequest->getAuthenticationRequirements();
            $context = $authRequest->getAuthenticationContext();

            // The grant reports this to the client, for which it does not need a user
            if ($context !== null && $requirements?->isMetBy($context) === false) {
                return;
            }

            if ($context === null && $requirements !== null && $authRequest->isAuthorizationApproved()) {
                throw new LogicException(
                    'The client has authentication requirements, so setAuthenticationContext() must be called on the'
                    . ' authorization request before it is completed'
                );
            }
        }

        if ($authRequest->getUser() === null) {
            throw new LogicException('An instance of UserEntityInterface should be set on the AuthorizationRequest');
        }
    }

    private function clientRequiresPushedAuthorizationRequests(AuthorizationRequestInterface $authRequest): bool
    {
        try {
            $client = $authRequest->getClient();
        } catch (Error) {
            // A custom grant does not have to set the client
            return false;
        }

        return $client instanceof PushedAuthorizationRequestClientInterface
            && $client->requiresPushedAuthorizationRequests();
    }

    private function pushedAuthorizationRequestRequired(): OAuthServerException
    {
        return OAuthServerException::invalidRequest('request_uri', 'The authorization request must be pushed (RFC 9126)');
    }

    /**
     * Get the token type that grants will return in the HTTP response.
     */
    protected function getResponseType(): ResponseTypeInterface
    {
        $responseType = clone $this->responseType;

        if ($responseType instanceof AbstractResponseType) {
            $responseType->setPrivateKey($this->privateKey);
        }

        $responseType->setEncryptionKey($this->encryptionKey);
        $this->shareClockWith($responseType);

        return $responseType;
    }

    /**
     * Set the default scope for the authorization server.
     */
    public function setDefaultScope(string $defaultScope): void
    {
        $this->defaultScope = $defaultScope;
    }

    /**
     * Sets whether to revoke refresh tokens or not (for all grant types).
     */
    public function revokeRefreshTokens(bool $revokeRefreshTokens): void
    {
        $this->revokeRefreshTokens = $revokeRefreshTokens;
    }

    /**
     * Set the clock for all grants, their responses and pushed authorization requests, in any order with
     * enableGrantType() and enablePushedAuthorizationRequests(). It replaces the clock of a grant.
     *
     * DPoPProofValidator and ClientAssertionValidator get their clock in the constructor. The `iat` and `nbf` claims of
     * access tokens are always set to the system time, unless the entity does it in another way.
     */
    public function setClock(ClockInterface $clock): void
    {
        $this->setOwnClock($clock);

        foreach ([...$this->enabledGrantTypes, $this->pushedAuthorizationRequestHandler] as $object) {
            $this->shareClockWith($object);
        }
    }

    /**
     * Go on accepting authorization codes and refresh tokens that were encrypted with these keys, so that the encryption key
     * can be changed without ending every session. Everything new is encrypted with the key of the constructor.
     *
     * Remove a key as soon as the last refresh token that was encrypted with it has expired, and right away if somebody
     * else may have it. All keys are tried for every invalid token, which takes long if they are strings instead of
     * Key objects.
     *
     * This applies to all grants that extend AbstractHandler, in any order with enableGrantType(). Use the same keys for
     * TokenServer.
     *
     * @param array<Key|string> $keys
     *
     * @throws InvalidArgumentException If a key is empty
     */
    public function setPreviousEncryptionKeys(
        #[SensitiveParameter]
        array $keys
    ): void {
        if (in_array('', $keys, true)) {
            throw new InvalidArgumentException('An encryption key cannot be empty');
        }

        $this->previousEncryptionKeys = $keys;

        foreach ($this->enabledGrantTypes as $grantType) {
            $this->passPreviousEncryptionKeys($grantType);
        }
    }

    private function passPreviousEncryptionKeys(GrantTypeInterface $grantType): void
    {
        if ($grantType instanceof AbstractHandler) {
            $grantType->setPreviousEncryptionKeys($this->previousEncryptionKeys);
        }
    }

    /**
     * Never issue an access token without an RFC 8707 resource, for all grants, in any order with enableGrantType().
     *
     * See {@see AbstractGrant::requireResource()} for what is refused.
     *
     * @throws LogicException If a grant does not support it
     */
    public function requireResource(): void
    {
        foreach ($this->enabledGrantTypes as $grantType) {
            self::passResourceRequirement($grantType);
        }

        $this->resourceRequired = true;
    }

    /**
     * A grant that knows nothing about the requirement could issue an unrestricted token.
     */
    private static function passResourceRequirement(GrantTypeInterface $grantType): void
    {
        if (!$grantType instanceof AbstractGrant) {
            throw new LogicException('The grant type must extend ' . AbstractGrant::class . ' to require a resource');
        }

        $grantType->requireResource();
    }

    /**
     * Enable DPoP (RFC 9449). Clients that send a DPoP proof to the token endpoint then get access tokens that are
     * bound to their key, which requires an access token entity that implements DPoPBoundTokenInterface. Refresh tokens
     * of public clients are bound to the key too, and the `dpop_jkt` parameter of an authorization request binds the
     * authorization code.
     *
     * @param bool $required Whether to reject token requests without a DPoP proof, and grants that issue tokens without
     *                       one, such as the implicit grant. To require it from some clients only, implement
     *                       DPoPClientEntityInterface
     */
    public function enableDPoP(DPoPProofValidator $proofValidator, bool $required = false): void
    {
        $this->dpopProofValidator = $proofValidator;
        $this->dpopRequired = $required;
    }

    /**
     * Whether DPoP is required for all clients.
     */
    public function requiresDPoP(): bool
    {
        return $this->dpopProofValidator !== null && $this->dpopRequired;
    }

    /**
     * Get the validator for the DPoP proofs of clients. Null if DPoP is not enabled.
     */
    public function getDPoPProofValidator(): ?DPoPProofValidator
    {
        return $this->dpopProofValidator;
    }

    /**
     * Check the proof without using it up. That is left to the grant, which knows when the client is authenticated:
     * otherwise anyone could fill the storage.
     *
     * @throws OAuthServerException
     */
    private function checkDPoPProof(ServerRequestInterface $request): ?DPoPProof
    {
        if ($this->dpopProofValidator === null) {
            return null;
        }

        if (!$request->hasHeader('DPoP')) {
            return $this->dpopRequired
                ? throw OAuthServerException::invalidDPoPProof('A DPoP proof is required')
                : null;
        }

        return $this->dpopProofValidator->check($request);
    }

    /**
     * @return Closure(): void Uses up the proof on the first successful call
     */
    private function createDPoPProofClaim(DPoPProof $dpopProof): Closure
    {
        $proofValidator = $this->dpopProofValidator ?? throw new LogicException('DPoP is not enabled');
        $claimed = false;

        return static function () use ($proofValidator, $dpopProof, &$claimed): void {
            if ($claimed === false) {
                $proofValidator->claim($dpopProof);
                $claimed = true;
            }
        };
    }

    /**
     * @param non-empty-string|null  $keyThumbprint
     * @param (Closure(): void)|null $claimProof
     */
    private function withDPoP(
        GrantTypeInterface $grantType,
        ?string $keyThumbprint = null,
        ?Closure $claimProof = null
    ): GrantTypeInterface {
        if ($this->dpopProofValidator === null) {
            return $grantType;
        }

        if ($grantType instanceof DPoPGrantTypeInterface) {
            return $grantType->withDPoP($this->dpopRequired, $keyThumbprint, $claimProof);
        }

        // The client would get a token that is not bound to its key
        return $keyThumbprint === null && $this->dpopRequired === false
            ? $grantType
            : throw self::grantWithoutDPoPSupport();
    }

    private static function grantWithoutDPoPSupport(): LogicException
    {
        return new LogicException('The grant type must implement ' . DPoPGrantTypeInterface::class . ' to support DPoP');
    }

    /**
     * @return non-empty-string|null
     */
    private static function getDPoPKeyThumbprint(AuthorizationRequestInterface $authRequest): ?string
    {
        return $authRequest instanceof DPoPAuthorizationRequestInterface ? $authRequest->getDPoPKeyThumbprint() : null;
    }

    /**
     * @throws LogicException If the grant ignored the `dpop_jkt` parameter
     */
    private function assertDPoPParameterIsKept(
        ServerRequestInterface $request,
        AuthorizationRequestInterface $authRequest
    ): void {
        $keyThumbprint = $request->getQueryParams()['dpop_jkt'] ?? '';

        if (
            $this->dpopProofValidator !== null
            && $keyThumbprint !== ''
            && $keyThumbprint !== self::getDPoPKeyThumbprint($authRequest)
        ) {
            throw new LogicException('The grant type must pass the dpop_jkt parameter on to the authorization request');
        }
    }

    /**
     * Other grants cannot know that a client must use DPoP. At the token endpoint the response type checks it.
     *
     * @throws LogicException
     */
    private function assertDPoPClientIsSupported(
        GrantTypeInterface $grantType,
        AuthorizationRequestInterface $authRequest
    ): void {
        if ($grantType instanceof DPoPGrantTypeInterface) {
            return;
        }

        try {
            $client = $authRequest->getClient();
        } catch (Error) {
            // A custom grant does not have to set the client
            return;
        }

        if ($client instanceof DPoPClientEntityInterface && $client->hasDPoPBoundAccessTokens()) {
            throw self::grantWithoutDPoPSupport();
        }
    }

    /**
     * Notice when a custom response type presents a bound token as a Bearer token.
     *
     * @throws LogicException
     */
    private function assertDPoPTokenType(ResponseInterface $response): void
    {
        $body = $response->getBody();

        // Some streams send everything right away
        if (!$body->isReadable() || !$body->isSeekable()) {
            return;
        }

        $parameters = json_decode((string) $body, true);
        $tokenType = is_array($parameters) ? $parameters['token_type'] ?? null : null;

        if (!is_string($tokenType) || strcasecmp($tokenType, 'DPoP') !== 0) {
            throw new LogicException('The `token_type` of a response with a DPoP-bound access token must be "DPoP"');
        }
    }

    private function setDPoPKeyThumbprint(ResponseTypeInterface $responseType, DPoPProof $dpopProof): void
    {
        if (!$responseType instanceof DPoPResponseTypeInterface) {
            throw new LogicException(
                'The response type must implement ' . DPoPResponseTypeInterface::class . ' to support DPoP'
            );
        }

        $responseType->setDPoPKeyThumbprint($dpopProof->keyThumbprint);
    }

    /**
     * Supply a new nonce with a successful response, which saves the client an extra request (RFC 9449, section 8.2).
     */
    private function addDPoPNonce(ResponseInterface $response, DPoPProof $dpopProof): ResponseInterface
    {
        $nonce = $this->dpopProofValidator?->getNonce();

        return $nonce === null || $nonce === $dpopProof->nonce ? $response : $response->withHeader('DPoP-Nonce', $nonce);
    }

    /**
     * Let clients authenticate with a JWT that they sign with their private key (`private_key_jwt`, RFC 7523). This is
     * for clients that implement ClientAssertionEntityInterface, for all grants, in any order with enableGrantType().
     *
     * If the authentication fails, the client only learns that it did, so that nobody can find out which clients exist.
     * The reason is in the previous exception. Log it to help the developers of a client:
     *
     *     catch (OAuthServerException $exception) {
     *         $logger->info($exception->getMessage(), ['reason' => $exception->getPrevious()?->getMessage()]);
     *     }
     *
     * @throws LogicException If a grant does not support it
     */
    public function setClientAssertionValidator(ClientAssertionValidator $clientAssertionValidator): void
    {
        foreach ($this->enabledGrantTypes as $grantType) {
            $this->passClientAssertionValidator($grantType, $clientAssertionValidator);
        }

        $this->clientAssertionValidator = $clientAssertionValidator;
    }

    /**
     * Get the validator for client assertions. Null if they are not enabled.
     */
    public function getClientAssertionValidator(): ?ClientAssertionValidator
    {
        return $this->clientAssertionValidator;
    }

    /**
     * A grant that knows nothing about client assertions could let a client do without one.
     */
    private function passClientAssertionValidator(
        GrantTypeInterface $grantType,
        ClientAssertionValidator $clientAssertionValidator
    ): void {
        if (!$grantType instanceof ClientAssertionAwareInterface) {
            throw new LogicException(
                'The grant type must implement ' . ClientAssertionAwareInterface::class . ' to support client assertions'
            );
        }

        $grantType->setClientAssertionValidator($clientAssertionValidator);
    }
}
