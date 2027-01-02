<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Exception;

use Exception;
use InvalidArgumentException;
use League\OAuth2\Server\AuthenticationRequirements;
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\DPoP\DPoPChallenge;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Throwable;

use function htmlspecialchars;
use function http_build_query;
use function sprintf;

class OAuthServerException extends Exception
{
    /**
     * @var array<string, string>
     */
    private array $payload;

    private ServerRequestInterface $serverRequest;

    private ?BearerChallenge $bearerChallenge = null;
    private ?AuthenticationRequirements $authenticationRequirements = null;

    private ?DPoPChallenge $dpopChallenge = null;

    private ?string $dpopNonce = null;

    private int $redirectStatusCode = 302;

    /**
     * Throw a new exception.
     */
    final public function __construct(string $message, int $code, private string $errorType, private int $httpStatusCode = 400, private ?string $hint = null, private ?string $redirectUri = null, ?Throwable $previous = null)
    {
        parent::__construct($message, $code, $previous);
        $this->payload = [
            'error'             => $errorType,
            'error_description' => $message,
        ];

        if ($hint !== null) {
            $this->payload['hint'] = $hint;
        }
    }

    /**
     * Returns the current payload.
     *
     * @return array<string, string>
     */
    public function getPayload(): array
    {
        return $this->payload;
    }

    /**
     * Updates the current payload.
     *
     * @param array<string, string> $payload
     */
    public function setPayload(array $payload): void
    {
        $this->payload = $payload;
    }

    /**
     * Leave the hint out of the response. Unlike a payload without it, this keeps the other members as they are.
     *
     * getHint() still returns it.
     */
    public function withoutHint(): static
    {
        unset($this->payload['hint']);

        return $this;
    }

    /**
     * Set the server request that is responsible for generating the exception
     */
    public function setServerRequest(ServerRequestInterface $serverRequest): void
    {
        $this->serverRequest = $serverRequest;
    }

    /**
     * Set the challenge a resource server sends in the `WWW-Authenticate` header
     */
    public function setBearerChallenge(BearerChallenge $bearerChallenge): void
    {
        $this->bearerChallenge = $bearerChallenge;
    }

    public function getBearerChallenge(): ?BearerChallenge
    {
        return $this->bearerChallenge;
    }

    /**
     * Set the DPoP challenge a resource server sends in the `WWW-Authenticate` header
     */
    public function setDPoPChallenge(DPoPChallenge $dpopChallenge): void
    {
        $this->dpopChallenge = $dpopChallenge;
    }

    public function getDPoPChallenge(): ?DPoPChallenge
    {
        return $this->dpopChallenge;
    }

    /**
     * Unsupported grant type error.
     */
    public static function unsupportedGrantType(): static
    {
        $errorMessage = 'The authorization grant type is not supported by the authorization server.';
        $hint = 'Check that all required parameters have been provided';

        return new static($errorMessage, 2, 'unsupported_grant_type', 400, $hint);
    }

    /**
     * Invalid request error.
     */
    public static function invalidRequest(string $parameter, ?string $hint = null, ?Throwable $previous = null): static
    {
        $errorMessage = 'The request is missing a required parameter, includes an invalid parameter value, ' .
            'includes a parameter more than once, or is otherwise malformed.';
        $hint = ($hint === null) ? sprintf('Check the `%s` parameter', $parameter) : $hint;

        return new static($errorMessage, 3, 'invalid_request', 400, $hint, null, $previous);
    }

    /**
     * Invalid client error.
     */
    public static function invalidClient(ServerRequestInterface $serverRequest): static
    {
        $exception = new static('Client authentication failed', 4, 'invalid_client', 401);

        $exception->setServerRequest($serverRequest);

        return $exception;
    }

    /**
     * Invalid scope error
     */
    public static function invalidScope(string $scope, string|null $redirectUri = null): static
    {
        $errorMessage = 'The requested scope is invalid, unknown, or malformed';

        if ($scope === '') {
            $hint = 'Specify a scope in the request or set a default scope';
        } else {
            $hint = sprintf(
                'Check the `%s` scope',
                htmlspecialchars($scope, ENT_QUOTES, 'UTF-8', false)
            );
        }

        return new static($errorMessage, 5, 'invalid_scope', 400, $hint, $redirectUri);
    }

    /**
     * Invalid credentials error.
     */
    public static function invalidCredentials(): static
    {
        return new static('The user credentials were incorrect.', 6, 'invalid_grant', 400);
    }

    /**
     * Server error.
     *
     * @codeCoverageIgnore
     */
    public static function serverError(string $hint, ?Throwable $previous = null): static
    {
        return new static(
            'The authorization server encountered an unexpected condition which prevented it from fulfilling'
            . ' the request: ' . $hint,
            7,
            'server_error',
            500,
            null,
            null,
            $previous
        );
    }

    /**
     * Invalid refresh token.
     */
    public static function invalidRefreshToken(?string $hint = null, ?Throwable $previous = null): static
    {
        return new static('The refresh token is invalid.', 8, 'invalid_grant', 400, $hint, null, $previous);
    }

    /**
     * Access denied.
     */
    public static function accessDenied(?string $hint = null, ?string $redirectUri = null, ?Throwable $previous = null): static
    {
        return new static(
            'The resource owner or authorization server denied the request.',
            9,
            'access_denied',
            401,
            $hint,
            $redirectUri,
            $previous
        );
    }

    /**
     * Invalid grant.
     */
    public static function invalidGrant(string $hint = ''): static
    {
        return new static(
            'The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token '
                . 'is invalid, expired, revoked, does not match the redirection URI used in the authorization request, '
                . 'or was issued to another client.',
            10,
            'invalid_grant',
            400,
            $hint
        );
    }

    public function getErrorType(): string
    {
        return $this->errorType;
    }

    /**
     * Expired token error.
     *
     * @param Throwable $previous Previous exception
     *
     * @return static
     */
    public static function expiredToken(?string $hint = null, ?Throwable $previous = null): static
    {
        $errorMessage = 'The `device_code` has expired and the device ' .
                        'authorization session has concluded.';

        return new static($errorMessage, 11, 'expired_token', 400, $hint, null, $previous);
    }

    public static function authorizationPending(string $hint = '', ?Throwable $previous = null): static
    {
        return new static(
            'The authorization request is still pending as the end user ' .
            'hasn\'t yet completed the user interaction steps. The client ' .
            'SHOULD repeat the Access Token Request to the token endpoint',
            12,
            'authorization_pending',
            400,
            $hint,
            null,
            $previous
        );
    }

    /**
     * Slow down error used with the Device Authorization Grant.
     *
     *
     * @return static
     */
    public static function slowDown(string $hint = '', ?Throwable $previous = null): static
    {
        return new static(
            'The authorization request is still pending and polling should ' .
                'continue, but the interval MUST be increased ' .
                'by 5 seconds for this and all subsequent requests.',
            13,
            'slow_down',
            400,
            $hint,
            null,
            $previous
        );
    }

    /**
     * Unauthorized client error.
     */
    public static function unauthorizedClient(?string $hint = null): static
    {
        return new static(
            'The authenticated client is not authorized to use this authorization grant type.',
            14,
            'unauthorized_client',
            400,
            $hint
        );
    }

    /**
     * Unmet authentication requirements error of an authorization server
     * (RFC 9470, section 5): the user was not authenticated in the way or as
     * recently as the client asked for.
     *
     * Completing an authorization request with an authentication context that is
     * not good enough throws this with the right redirect URI.
     */
    public static function unmetAuthenticationRequirements(?string $hint = null, ?string $redirectUri = null): static
    {
        return new static(
            'The authorization server is unable to meet the requirements of the client for the authentication of the user.',
            30,
            'unmet_authentication_requirements',
            400,
            $hint,
            $redirectUri
        );
    }

    /**
     * Unsupported response type error.
     */
    public static function unsupportedResponseType(): static
    {
        $errorMessage = 'The authorization server does not support the requested response type.';
        $hint = 'Check the `response_type` parameter';

        return new static($errorMessage, 15, 'unsupported_response_type', 400, $hint);
    }

    /**
     * Insufficient scope error of a resource server (RFC 6750, section 3.1).
     *
     * @param list<string>         $requiredScopes   All scopes the operation requires
     * @param string|null          $errorDescription Printable ASCII without `"` and `\`
     * @param BearerChallenge|null $challenge        Supplies the other parameters of the challenge
     *
     * @throws InvalidArgumentException If the scopes are empty or malformed, or the description is malformed
     */
    public static function insufficientScope(array $requiredScopes, ?string $errorDescription = null, ?BearerChallenge $challenge = null, ?Throwable $previous = null): static
    {
        if ($requiredScopes === []) {
            throw new InvalidArgumentException('At least one required scope must be given');
        }

        if ($errorDescription !== null && !BearerChallenge::isValidErrorText($errorDescription)) {
            throw new InvalidArgumentException(
                'The error description must only contain characters allowed by RFC 6750, section 3'
            );
        }

        $exception = new static(
            $errorDescription ?? 'The request requires higher privileges than provided by the access token.',
            18,
            'insufficient_scope',
            403,
            null,
            null,
            $previous
        );

        $exception->setBearerChallenge(
            (new BearerChallenge(scopes: $requiredScopes))->withDefaults($challenge ?? new BearerChallenge())
        );

        return $exception;
    }

    /**
     * Invalid token error of a resource server (RFC 6750, section 3.1).
     *
     * Only use this when the request contained an access token.
     *
     * @param BearerChallenge|null $challenge Supplies the other parameters of the challenge
     */
    public static function invalidToken(?string $hint = null, ?BearerChallenge $challenge = null, ?Throwable $previous = null): static
    {
        $exception = new static(
            'The access token provided is expired, revoked, malformed, or invalid for other reasons.',
            19,
            'invalid_token',
            401,
            $hint,
            null,
            $previous
        );

        $exception->setBearerChallenge($challenge ?? new BearerChallenge());

        return $exception;
    }

    /**
     * Invalid target error.
     *
     * The requested resource is invalid, missing, unknown, or malformed.
     *
     * @see https://datatracker.ietf.org/doc/html/rfc8707#section-2
     */
    public static function invalidTarget(?string $hint = null, ?string $redirectUri = null): static
    {
        return new static(
            'The requested resource is invalid, missing, unknown, or malformed.',
            16,
            'invalid_target',
            400,
            $hint,
            $redirectUri
        );
    }

    /**
     * Unsupported Token Type error (RFC 7009, section 2.2.1).
     */
    public static function unsupportedTokenType(?string $hint = null): static
    {
        return new static(
            'The authorization server does not support the revocation of the presented token type.',
            17,
            'unsupported_token_type',
            400,
            $hint
        );
    }

    /**
     * Insufficient user authentication error of a resource server (RFC 9470,
     * section 3).
     *
     * @param string|null          $errorDescription Printable ASCII without `"` and `\`
     * @param BearerChallenge|null $challenge        Supplies the other parameters of the challenge
     *
     * @throws InvalidArgumentException If the description is malformed
     */
    public static function insufficientUserAuthentication(AuthenticationRequirements $requirements, ?string $errorDescription = null, ?BearerChallenge $challenge = null): static
    {
        if ($errorDescription !== null && !BearerChallenge::isValidErrorText($errorDescription)) {
            throw new InvalidArgumentException(
                'The error description must only contain characters allowed by RFC 6750, section 3'
            );
        }

        $exception = new static(
            $errorDescription ?? 'The authentication of the user does not meet the requirements of the protected resource.',
            31,
            'insufficient_user_authentication',
            401
        );

        $exception->authenticationRequirements = $requirements;
        $exception->setBearerChallenge($challenge ?? new BearerChallenge());

        return $exception;
    }

    /**
     * Get the requirements that an `insufficient_user_authentication` error is about.
     */
    public function getAuthenticationRequirements(): ?AuthenticationRequirements
    {
        return $this->authenticationRequirements;
    }

    /**
     * Invalid request URI error (RFC 9101, section 7).
     */
    public static function invalidRequestUri(?string $hint = null): static
    {
        return new static(
            'The `request_uri` in the authorization request is invalid.',
            40,
            'invalid_request_uri',
            400,
            $hint
        );
    }

    /**
     * Invalid DPoP proof error (RFC 9449, sections 5 and 7.1).
     *
     * @param DPoPChallenge|null $challenge Only for resource servers, which respond with 401 instead of 400
     */
    public static function invalidDPoPProof(?string $hint = null, ?DPoPChallenge $challenge = null, ?Throwable $previous = null): static
    {
        $exception = new static(
            'The DPoP proof is missing or invalid.',
            20,
            'invalid_dpop_proof',
            $challenge === null ? 400 : 401,
            $hint,
            null,
            $previous
        );

        $exception->dpopChallenge = $challenge?->withError($exception->getErrorType(), $exception->getMessage());

        return $exception;
    }

    /**
     * The DPoP proof has no nonce, or not a recent one (RFC 9449, sections 8 and 9).
     *
     * @param non-empty-string   $nonce     The nonce to use. Printable ASCII without spaces, `"` and `\`
     * @param DPoPChallenge|null $challenge Only for resource servers, which respond with 401 instead of 400
     */
    public static function useDPoPNonce(string $nonce, ?DPoPChallenge $challenge = null): static
    {
        $exception = new static(
            'The DPoP proof must contain the nonce supplied by the server.',
            21,
            'use_dpop_nonce',
            $challenge === null ? 400 : 401
        );

        $exception->dpopChallenge = $challenge?->withError($exception->getErrorType(), $exception->getMessage());
        $exception->dpopNonce = $nonce;

        return $exception;
    }

    /**
     * Generate a HTTP response.
     */
    public function generateHttpResponse(ResponseInterface $response, bool $useFragment = false, int $jsonOptions = 0): ResponseInterface
    {
        $headers = $this->getHttpHeaders();

        $payload = $this->getPayload();

        if ($this->redirectUri !== null) {
            // Responses of the implicit grant already have a fragment, whatever the caller says
            if ($useFragment === true || str_contains($this->redirectUri, '#')) {
                $this->redirectUri .= (str_contains($this->redirectUri, '#') === false) ? '#' : '&';
            } else {
                $this->redirectUri .= (str_contains($this->redirectUri, '?') === false) ? '?' : '&';
            }

            return $response
                ->withStatus($this->redirectStatusCode)
                ->withHeader('Cache-Control', 'no-store')
                ->withHeader('Pragma', 'no-cache')
                ->withHeader('Location', $this->redirectUri . http_build_query($payload));
        }

        foreach ($headers as $header => $content) {
            $response = $response->withHeader($header, $content);
        }

        $jsonEncodedPayload = json_encode($payload, $jsonOptions);

        $responseBody = $jsonEncodedPayload === false ? 'JSON encoding of payload failed' : $jsonEncodedPayload;

        $response->getBody()->write($responseBody);

        return $response->withStatus($this->getHttpStatusCode());
    }

    /**
     * Get all headers that have to be send with the error response.
     *
     * @return array<string, string> Array with header values
     */
    public function getHttpHeaders(): array
    {
        $headers = [
            'Content-type' => 'application/json',
            // Errors may be about a token or a code, like the responses in RFC 6749, section 5.1. Also, a cached response
            // would supply an old DPoP nonce (RFC 9449, section 8.2)
            'Cache-Control' => 'no-store',
            'Pragma' => 'no-cache',
        ];

        // Add "WWW-Authenticate" header
        //
        // RFC 6749, section 5.2.:
        // "If the client attempted to authenticate via the 'Authorization'
        // request header field, the authorization server MUST
        // respond with an HTTP 401 (Unauthorized) status code and
        // include the "WWW-Authenticate" response header field
        // matching the authentication scheme used by the client.
        if ($this->errorType === 'invalid_client' && $this->requestHasAuthorizationHeader()) {
            $authScheme = str_starts_with($this->serverRequest->getHeader('Authorization')[0], 'Bearer') ? 'Bearer' : 'Basic';

            $headers['WWW-Authenticate'] = $authScheme . ' realm="OAuth"';
        } elseif ($this->bearerChallenge !== null) {
            $header = $this->getBearerChallengeHeader($this->bearerChallenge);

            if ($header !== null) {
                $headers['WWW-Authenticate'] = $header;
            }
        }

        if ($this->dpopChallenge !== null) {
            $headers['WWW-Authenticate'] = isset($headers['WWW-Authenticate'])
                ? $headers['WWW-Authenticate'] . ', ' . $this->dpopChallenge->toHeaderValue()
                : $this->dpopChallenge->toHeaderValue();
        }

        if ($this->dpopNonce !== null) {
            $headers['DPoP-Nonce'] = $this->dpopNonce;
        }

        return $headers;
    }

    private function getBearerChallengeHeader(BearerChallenge $challenge): ?string
    {
        // `access_denied` is not an error code of RFC 6750. It is used when the
        // request had no token, in which case no error information should be
        // included in the challenge (section 3.1). The same goes for a request
        // that used the DPoP scheme (RFC 9449, section 7.2). The error type of a
        // custom exception may have characters that are not allowed in the header.
        if (
            $this->errorType === 'access_denied'
            || $this->dpopChallenge?->hasError() === true
            || !BearerChallenge::isValidErrorText($this->errorType)
        ) {
            // A challenge needs at least one parameter
            return $challenge->isEmpty() ? null : $challenge->toHeaderValue();
        }

        // The message may come from a custom validator. The description is
        // optional, so leave it out if it does not fit, or if the application
        // has removed it from the body.
        $description = $this->getMessage();

        if (
            !BearerChallenge::isValidErrorText($description)
            || ($this->getPayload()['error_description'] ?? null) !== $description
        ) {
            $description = null;
        }

        return $challenge->toHeaderValue(
            $this->errorType,
            $description,
            $this->authenticationRequirements?->toChallengeParameters() ?? []
        );
    }

    /**
     * Check if the exception has an associated redirect URI.
     *
     * Returns whether the exception includes a redirect, since
     * getHttpStatusCode() doesn't return a 302 or 303 when there's a
     * redirect enabled. This helps when you want to override local
     * error pages but want to let redirects through.
     */
    public function hasRedirect(): bool
    {
        return $this->redirectUri !== null;
    }

    /**
     * Returns the Redirect URI used for redirecting.
     */
    public function getRedirectUri(): ?string
    {
        return $this->redirectUri;
    }

    /**
     * Set the Redirect URI used for redirecting.
     */
    public function withRedirectUri(string $redirectUri): static
    {
        $this->redirectUri = $redirectUri;

        return $this;
    }

    /**
     * Set the status code of the redirect, if there is one: 302 or 303.
     *
     * @throws InvalidArgumentException If browsers might repeat the request at the client, which would get the password
     *                                  that the user entered (RFC 9700, section 4.12)
     */
    public function withRedirectStatusCode(int $statusCode): static
    {
        if ($statusCode !== 302 && $statusCode !== 303) {
            throw new InvalidArgumentException('The status code of a redirect must be 302 or 303');
        }

        $this->redirectStatusCode = $statusCode;

        return $this;
    }

    /**
     * Returns the HTTP status code to send when the exceptions is output.
     */
    public function getHttpStatusCode(): int
    {
        return $this->httpStatusCode;
    }

    public function getHint(): ?string
    {
        return $this->hint;
    }

    /**
     * Check if the request has a non-empty 'Authorization' header value.
     *
     * Returns true if the header is present and not an empty string, false
     * otherwise.
     */
    private function requestHasAuthorizationHeader(): bool
    {
        if (!$this->serverRequest->hasHeader('Authorization')) {
            return false;
        }

        $authorizationHeader = $this->serverRequest->getHeader('Authorization');

        // Common .htaccess configurations yield an empty string for the
        // 'Authorization' header when one is not provided by the client.
        // For practical purposes that case should be treated as though the
        // header isn't present.
        // See https://github.com/thephpleague/oauth2-server/issues/1162
        if ($authorizationHeader === [] || $authorizationHeader[0] === '') {
            return false;
        }

        return true;
    }
}
