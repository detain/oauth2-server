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

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\DPoPTokenValidator;
use League\OAuth2\Server\DPoP\DPoPChallenge;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use Throwable;

use function in_array;
use function preg_match;
use function time;

class ResourceServer
{
    use ErrorHintTrait;

    private CryptKeyInterface $publicKey;

    private ?BearerChallenge $bearerChallenge = null;

    private ?DPoPProofValidator $dpopProofValidator = null;

    private DPoPChallenge $dpopChallenge;

    private bool $dpopRequired = false;

    public function __construct(
        private AccessTokenRepositoryInterface $accessTokenRepository,
        CryptKeyInterface|string $publicKey,
        private ?AuthorizationValidatorInterface $authorizationValidator = null
    ) {
        if ($publicKey instanceof CryptKeyInterface === false) {
            $publicKey = new CryptKey($publicKey);
        }

        // Any other validator does not get the key
        if ($authorizationValidator === null || $authorizationValidator instanceof BearerTokenValidator) {
            JwtKey::assertCanVerify($publicKey);
        }

        $this->publicKey = $publicKey;
    }

    protected function getAuthorizationValidator(): AuthorizationValidatorInterface
    {
        if ($this->authorizationValidator instanceof AuthorizationValidatorInterface === false) {
            $this->authorizationValidator = new BearerTokenValidator($this->accessTokenRepository);
        }

        if ($this->authorizationValidator instanceof BearerTokenValidator === true) {
            $this->authorizationValidator->setPublicKey($this->publicKey);
        }

        return $this->authorizationValidator;
    }

    /**
     * Determine the access token validity.
     *
     * @throws OAuthServerException
     */
    public function validateAuthenticatedRequest(ServerRequestInterface $request): ServerRequestInterface
    {
        try {
            $validator = $this->getAuthorizationValidator();

            if ($this->dpopProofValidator !== null) {
                $validator = new DPoPTokenValidator(
                    $validator,
                    $this->dpopProofValidator,
                    $this->dpopChallenge,
                    $this->dpopRequired
                );
            }

            return $validator->validateAuthorization($request);
        } catch (OAuthServerException $exception) {
            throw $this->applyErrorHintOption(
                $this->bearerChallenge === null
                    ? $exception
                    : $this->addBearerChallenge($exception, $request, $this->bearerChallenge)
            );
        }
    }

    /**
     * Accept DPoP-bound access tokens (RFC 9449, section 7) in addition to Bearer tokens. A rejected request then gets
     * a `WWW-Authenticate: DPoP` challenge.
     *
     * Without this call such tokens are rejected, because there is no proof that the client has the key.
     *
     * @param bool $required Whether to reject Bearer tokens
     */
    public function enableDPoP(
        DPoPProofValidator $proofValidator,
        DPoPChallenge $challenge = new DPoPChallenge(),
        bool $required = false
    ): void {
        $this->dpopProofValidator = $proofValidator;
        $this->dpopChallenge = $challenge;
        $this->dpopRequired = $required;
    }

    /**
     * Send a `WWW-Authenticate: Bearer` challenge (RFC 6750, section 3) with
     * every rejected request.
     *
     * A request with a Bearer token that is denied then fails with the
     * `invalid_token` error instead of `access_denied`. That is a new exception
     * with the original one as the previous exception. It keeps the hint and a
     * payload that was changed with setPayload(). A request without a token gets
     * a challenge without an error code.
     *
     * An exception of a subclass of OAuthServerException is never replaced. Use
     * the error type `invalid_token` in it if the challenge should say so.
     *
     * An `access_denied` error with status 403 about a request with a token gets
     * no challenge, because a new token would not help.
     *
     * @throws LogicException If the challenge has no parameters
     */
    public function setBearerChallenge(BearerChallenge $challenge): void
    {
        // Detect an unusable challenge now instead of on the first request
        $challenge->toHeaderValue();

        $this->bearerChallenge = $challenge;
    }

    /**
     * Create the 403 response to a valid token that lacks the scopes needed for
     * an operation, using the configured challenge if there is one.
     *
     * @param list<string> $requiredScopes   All scopes the operation requires, including those the token already has
     * @param string|null  $errorDescription For developers. Printable ASCII without `"` and `\`
     * @param ServerRequestInterface|null $request The validated request. Needed for the challenge if it used DPoP
     *
     * @throws InvalidArgumentException If the scopes are empty or malformed, or the description is malformed
     */
    public function insufficientScope(array $requiredScopes, ?string $errorDescription = null, ?Throwable $previous = null, ?ServerRequestInterface $request = null): OAuthServerException
    {
        $exception = OAuthServerException::insufficientScope(
            $requiredScopes,
            $errorDescription,
            $this->bearerChallenge,
            $previous
        );

        return $request === null ? $exception : $this->addDPoPChallenge($exception, $request, $requiredScopes);
    }

    /**
     * Put the error in a DPoP challenge if the access token was sent with that scheme (RFC 9449, section 7.1).
     *
     * @param list<string>          $scopes
     * @param array<string, string> $additionalParameters
     */
    private function addDPoPChallenge(
        OAuthServerException $exception,
        ServerRequestInterface $request,
        array $scopes = [],
        array $additionalParameters = []
    ): OAuthServerException {
        if ($this->dpopProofValidator !== null && $request->getAttribute('oauth_dpop_jkt') !== null) {
            $exception->setDPoPChallenge(
                $this->dpopChallenge
                    ->withParameters($scopes, $additionalParameters)
                    ->withAlgorithms($this->dpopProofValidator->getAlgorithms())
                    ->withError($exception->getErrorType(), $exception->getMessage())
            );
        }

        return $exception;
    }

    private function addBearerChallenge(OAuthServerException $exception, ServerRequestInterface $request, BearerChallenge $challenge): OAuthServerException
    {
        // Only client errors about the credentials are answered with a challenge
        if ($exception->hasRedirect() || !in_array($exception->getHttpStatusCode(), [400, 401, 403], true)) {
            return $exception;
        }

        $isDenied = $exception->getErrorType() === 'access_denied';
        $hasBearerToken = $this->hasToken($request, 'Bearer');

        // The token was understood, but access is refused for another reason. A
        // challenge would ask the client for a new token, which does not help.
        if (
            $isDenied
            && $exception->getHttpStatusCode() === 403
            && ($hasBearerToken || $this->hasToken($request, 'DPoP'))
        ) {
            return $exception;
        }

        if (
            $isDenied
            && $hasBearerToken
            && $exception->getHttpStatusCode() === 401
            // The application may have its own handling for a subclass
            && $exception::class === OAuthServerException::class
        ) {
            return $this->createInvalidToken($exception, $challenge);
        }

        $exception->setBearerChallenge($exception->getBearerChallenge()?->withDefaults($challenge) ?? $challenge);

        return $exception;
    }

    /**
     * Keeps a payload that the validator has changed, which may have been done
     * to hide something such as the hint.
     */
    private function createInvalidToken(OAuthServerException $exception, BearerChallenge $challenge): OAuthServerException
    {
        $invalidToken = OAuthServerException::invalidToken($exception->getHint(), $challenge, $exception);
        $payload = $exception->getPayload();

        if (($payload['error'] ?? null) === $exception->getErrorType()) {
            $payload['error'] = $invalidToken->getErrorType();
        }

        if (($payload['error_description'] ?? null) === $exception->getMessage()) {
            $payload['error_description'] = $invalidToken->getMessage();
        }

        $invalidToken->setPayload($payload);

        if ($exception->getDPoPChallenge() !== null) {
            $invalidToken->setDPoPChallenge($exception->getDPoPChallenge());
        }

        return $invalidToken;
    }

    /**
     * Another scheme, or the scheme without a token, does not count as
     * authentication information (RFC 6750, section 3.1).
     */
    private function hasToken(ServerRequestInterface $request, string $scheme): bool
    {
        return preg_match('/^\s*' . $scheme . '\s+\S/i', $request->getHeader('Authorization')[0] ?? '') === 1;
    }

    /**
     * Require that the user authenticated in a certain way or recently (RFC 9470).
     *
     * Call this with the request that validateAuthenticatedRequest() returned.
     * The error is a 401 response with a challenge that tells the client what
     * to ask the authorization server for. A token that does not say how or when
     * the user authenticated does not meet the requirement.
     *
     * @param string[]    $acrValues        The acceptable `acr` values in order of preference, or none if any will do.
     *                                      They are compared as strings, so list every value that is good enough.
     * @param int|null    $maxAge           Seconds since the user last actively authenticated, or null if it does not
     *                                      matter
     * @param int         $leeway           Tolerated clock skew in seconds
     * @param string|null $errorDescription For developers. Printable ASCII without `"` and `\`
     *
     * @throws OAuthServerException     If the authentication does not meet the requirements
     * @throws InvalidArgumentException If nothing is required, or an argument is malformed
     */
    public function requireAuthentication(
        ServerRequestInterface $request,
        array $acrValues = [],
        ?int $maxAge = null,
        int $leeway = 0,
        ?string $errorDescription = null
    ): void {
        if ($leeway < 0) {
            throw new InvalidArgumentException('The leeway cannot be negative');
        }

        $now = time();
        $requirements = new AuthenticationRequirements($acrValues, $maxAge, new DateTimeImmutable('@' . ($now - $leeway)));
        $context = AuthenticationContext::fromClaims([
            'acr' => $request->getAttribute('oauth_acr'),
            'auth_time' => $request->getAttribute('oauth_auth_time'),
        ]);

        $authTime = $context?->getAuthTime()?->getTimestamp() ?? 0;

        // The age is unknown if the time is in the future, and it would count as recent for too long
        if (!$requirements->isMetBy($context) || ($maxAge !== null && $authTime > $now + $leeway)) {
            throw $this->addDPoPChallenge(
                OAuthServerException::insufficientUserAuthentication(
                    $requirements,
                    $errorDescription,
                    $this->bearerChallenge
                ),
                $request,
                additionalParameters: $requirements->toChallengeParameters()
            );
        }
    }
}
