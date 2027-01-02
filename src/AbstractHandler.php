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

use League\OAuth2\Server\ClientAssertion\ClientAssertion;
use League\OAuth2\Server\ClientAssertion\ClientAssertionAwareInterface;
use League\OAuth2\Server\ClientAssertion\ClientAssertionTrait;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

use function array_key_exists;
use function base64_decode;
use function count;
use function explode;
use function is_array;
use function is_scalar;
use function json_decode;
use function preg_match;
use function str_contains;
use function stripos;
use function substr;
use function trim;
use function urldecode;

/**
 * Client authentication and request parsing shared by the grants and the token handlers.
 */
abstract class AbstractHandler implements EmitterAwareInterface, ClientAssertionAwareInterface
{
    use ClientAssertionTrait;
    use EmitterAwarePolyfill;
    use CryptTrait;

    protected ClientRepositoryInterface $clientRepository;

    protected AccessTokenRepositoryInterface $accessTokenRepository;

    protected RefreshTokenRepositoryInterface $refreshTokenRepository;

    public function setClientRepository(ClientRepositoryInterface $clientRepository): void
    {
        $this->clientRepository = $clientRepository;
    }

    public function setAccessTokenRepository(AccessTokenRepositoryInterface $accessTokenRepository): void
    {
        $this->accessTokenRepository = $accessTokenRepository;
    }

    public function setRefreshTokenRepository(RefreshTokenRepositoryInterface $refreshTokenRepository): void
    {
        $this->refreshTokenRepository = $refreshTokenRepository;
    }

    /**
     * Validate the client.
     *
     * @throws OAuthServerException
     */
    protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
    {
        $client = $this->validateClientAssertion($request);

        if ($client !== null) {
            return $client;
        }

        [$clientId, $clientSecret] = $this->getClientCredentials($request);

        $refusal = null;

        try {
            $client = $this->getClientEntityOrFail($clientId, $request);
        } catch (OAuthServerException $exception) {
            // An error about the client, such as `unauthorized_client`, is only for the client itself. Everybody else is
            // told that the authentication failed, as for a client that does not exist.
            $client = $exception->getErrorType() === 'invalid_client' || $exception->getHttpStatusCode() >= 500
                ? null
                : $this->clientRepository->getClientEntity($clientId);

            if ($client === null) {
                throw $exception;
            }

            $refusal = $exception;
        }

        $this->assertNoClientAssertionRequired($client, $request);

        // A missing secret is a failed authentication too (RFC 6749, section 5.2, "no client authentication included")
        if ($client->isConfidential() && !$this->isClientSecretValid($clientId, $clientSecret, $request)) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidClient($request);
        }

        return $refusal === null ? $client : throw $refusal;
    }

    private function isClientSecretValid(
        string $clientId,
        #[SensitiveParameter]
        string $clientSecret,
        ServerRequestInterface $request
    ): bool {
        if ($clientSecret === '') {
            return false;
        }

        $grantType = $this instanceof GrantTypeInterface ? $this->getIdentifier() : null;

        if ($this->clientRepository->validateClient($clientId, $clientSecret, $grantType)) {
            return true;
        }

        // In the Basic header the secret should be form-encoded (RFC 6749, section 2.3.1). Many clients do not encode it,
        // so it is only decoded if it is wrong as it was sent.
        $decodedSecret = trim(urldecode($clientSecret));

        return $decodedSecret !== ''
            && $decodedSecret !== $clientSecret
            && $this->getBasicAuthCredentials($request)[0] !== null
            && $this->clientRepository->validateClient($clientId, $decodedSecret, $grantType);
    }

    /**
     * Get the client identifier from the user name in a Basic header, which should be form-encoded. Like the secret, it
     * is used as it was sent if that is right.
     */
    private function getClientIdFromBasicAuthUser(string $basicAuthUser): string
    {
        $clientId = trim($basicAuthUser);
        $decodedClientId = trim(urldecode($basicAuthUser));

        return $decodedClientId === ''
            || $decodedClientId === $clientId
            || $this->clientRepository->getClientEntity($clientId) !== null
                ? $clientId
                : $decodedClientId;
    }

    /**
     * Wrapper around ClientRepository::getClientEntity() that ensures we emit
     * an event and throw an exception if the repo doesn't return a client
     * entity.
     *
     * This is a bit of defensive coding because the interface contract
     * doesn't actually enforce non-null returns/exception-on-no-client so
     * getClientEntity might return null. By contrast, this method will
     * always either return a ClientEntityInterface or throw.
     *
     * Except at the authorization endpoint, it also refuses a client that has
     * to authenticate with a client assertion and did not, in case a subclass
     * checks the client secret itself. To get the client, use
     * validateClient().
     *
     * @throws OAuthServerException
     */
    protected function getClientEntityOrFail(string $clientId, ServerRequestInterface $request): ClientEntityInterface
    {
        $client = $this->clientRepository->getClientEntity($clientId);

        if ($client instanceof ClientEntityInterface === false) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));
            throw OAuthServerException::invalidClient($request);
        }

        // The authorization endpoint, which only grants have, only identifies the client
        if (
            $request->getAttribute(ClientAssertion::class) instanceof ClientAssertion === false
            && (!$this instanceof GrantTypeInterface || $this->canRespondToAccessTokenRequest($request))
        ) {
            $this->assertNoClientAssertionRequired($client, $request);
        }

        return $client;
    }

    /**
     * Gets the client credentials from the request from the request body or
     * the Http Basic Authorization header, but not from both
     *
     * The secret is returned as it was sent. In the header it may be form-encoded, which validateClient() takes care of.
     *
     * @return array{0:non-empty-string,1:string}
     *
     * @throws OAuthServerException
     */
    protected function getClientCredentials(ServerRequestInterface $request): array
    {
        [$basicAuthUser, $basicAuthPassword] = $this->getBasicAuthCredentials($request);
        $basicAuthPassword = trim($basicAuthPassword ?? '');

        $clientId = $this->getRequestParameter('client_id', $request);
        $authorizationHeader = $request->getHeaderLine('Authorization');
        // Also finds "Basic" without credentials, followed by a tab, or in a second header
        $isBasic = preg_match('/(?:^|,)\s*Basic(?:\s|,|$)/i', $authorizationHeader) === 1;
        $isUsable = trim((string) $basicAuthUser) !== '' && count($request->getHeader('Authorization')) === 1;
        $isOnlyAuthentication = $clientId === null && $authorizationHeader !== '';

        // A Basic header without a usable user name must not be ignored in favour of the request body: a proxy or an
        // access log may read another client from it. Another scheme only matters if nothing else names a client.
        if (($isBasic || $isOnlyAuthentication) && !$isUsable) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidClient($request);
        }

        if ($clientId === null && $basicAuthUser !== null) {
            $clientId = $this->getRequestParameter(
                'client_id',
                $request,
                $this->getClientIdFromBasicAuthUser($basicAuthUser)
            );
        }

        if ($clientId === null) {
            throw OAuthServerException::invalidRequest('client_id');
        }

        $clientSecret = $this->getRequestParameter('client_secret', $request);

        if ($basicAuthUser !== null) {
            // RFC 6749, section 2.3: "The client MUST NOT use more than one authentication method in each request."
            if ($clientSecret !== null) {
                throw OAuthServerException::invalidRequest(
                    'client_secret',
                    'Send the client secret in the `Authorization` header or in the request body, not in both'
                );
            }

            // Section 2.3.1 wants the user name form-encoded, but many clients do not encode it. If the name as it was
            // sent belongs to a client too, nobody can tell which of the two is meant.
            $isSameClient = $clientId === trim($basicAuthUser) || (
                $clientId === trim(urldecode($basicAuthUser))
                && $this->clientRepository->getClientEntity(trim($basicAuthUser)) === null
            );

            if ($isSameClient === false) {
                throw OAuthServerException::invalidRequest(
                    'client_id',
                    'The `client_id` parameter and the `Authorization` header name different clients'
                );
            }

            $clientSecret = $basicAuthPassword;
        }

        return [$clientId, $clientSecret ?? ''];
    }

    /**
     * Parse request parameter.
     *
     * @param array<array-key, mixed> $request
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    private static function parseParam(string $parameter, array $request, ?string $default = null): ?string
    {
        $value = $request[$parameter] ?? '';

        if (is_scalar($value)) {
            $value = (string) $value;

            // Whitespace is significant in these values
            if ($parameter !== 'password' && $parameter !== 'state') {
                $value = trim($value);
            }
        } else {
            throw OAuthServerException::invalidRequest($parameter);
        }

        if ($value === '') {
            $value = $default === null ? null : trim($default);

            if ($value === '') {
                $value = null;
            }
        }

        return $value;
    }

    /**
     * Retrieve request parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getRequestParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, (array) $request->getParsedBody(), $default);
    }

    /**
     * Retrieve HTTP Basic Auth credentials with the Authorization header
     * of a request. First index of the returned array is the username,
     * second is the password (so list() will work). If the header does
     * not exist, or is otherwise an invalid HTTP Basic header, return
     * [null, null].
     *
     * @return array{0:non-empty-string,1:string}|array{0:null,1:null}
     */
    protected function getBasicAuthCredentials(ServerRequestInterface $request): array
    {
        if (!$request->hasHeader('Authorization')) {
            return [null, null];
        }

        $header = $request->getHeader('Authorization')[0];
        if (stripos($header, 'Basic ') !== 0) {
            return [null, null];
        }

        $decoded = base64_decode(substr($header, 6), true);

        if ($decoded === false) {
            return [null, null];
        }

        if (str_contains($decoded, ':') === false) {
            return [null, null]; // HTTP Basic header without colon isn't valid
        }

        [$username, $password] = explode(':', $decoded, 2);

        if ($username === '') {
            return [null, null];
        }

        return [$username, $password];
    }

    /**
     * Retrieve query string parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getQueryStringParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, $request->getQueryParams(), $default);
    }

    /**
     * Retrieve cookie parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getCookieParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, $request->getCookieParams(), $default);
    }

    /**
     * Retrieve server parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getServerParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, $request->getServerParams(), $default);
    }

    /**
     * Decode a decrypted refresh token payload and check that it has every key
     * of a refresh token. Authorization codes are encrypted with the same key,
     * so a payload that decrypts is not necessarily a refresh token.
     *
     * @return array<array-key, mixed>
     *
     * @throws OAuthServerException
     */
    protected function decodeRefreshTokenPayload(
        #[SensitiveParameter]
        string $payload
    ): array {
        $refreshTokenData = json_decode($payload, true);

        if (
            !is_array($refreshTokenData)
            || !isset(
                $refreshTokenData['client_id'],
                $refreshTokenData['refresh_token_id'],
                $refreshTokenData['access_token_id'],
                $refreshTokenData['scopes'],
                $refreshTokenData['expire_time']
            )
            || !array_key_exists('user_id', $refreshTokenData)
        ) {
            throw OAuthServerException::invalidRefreshToken('Refresh token malformed');
        }

        return $refreshTokenData;
    }
}
