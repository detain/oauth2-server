<?php

/**
 * @author      Hafez Divandari <hafezdivandari@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use Defuse\Crypto\Key;
use InvalidArgumentException;
use League\OAuth2\Server\ClientAssertion\ClientAssertionAwareInterface;
use League\OAuth2\Server\ClientAssertion\ClientAssertionValidator;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Handlers\TokenHandlerInterface;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;
use League\OAuth2\Server\Handlers\TokenRevocationHandler;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

use function in_array;

/**
 * Serves the token revocation (RFC 7009) and token introspection (RFC 7662) endpoints.
 *
 * Clients authenticate as they do at the token endpoint, except that no grant type is involved:
 * ClientRepositoryInterface::validateClient() is called with null as the grant type.
 *
 * Use a key pair for one issuer only. Every access token that was signed with the private key is taken for one of this
 * server, and an "iss" claim is not checked. If several issuers, for example the tenants of one installation, share the
 * key pair, introspection reports the tokens of the others as active, unless the access token repository treats unknown
 * identifiers as revoked.
 */
class TokenServer implements ClockAwareInterface, EmitterAwareInterface
{
    use ClockAwareTrait;
    use EmitterAwarePolyfill;
    use ErrorHintTrait;

    private CryptKeyInterface $publicKey;

    private ?TokenHandlerInterface $tokenRevocationHandler = null;

    private ?TokenHandlerInterface $tokenIntrospectionHandler = null;

    private ?ClientAssertionValidator $clientAssertionValidator = null;

    /**
     * @var array<Key|string>|null
     */
    private ?array $previousEncryptionKeys = null;

    public function __construct(
        private ClientRepositoryInterface $clientRepository,
        private AccessTokenRepositoryInterface $accessTokenRepository,
        private RefreshTokenRepositoryInterface $refreshTokenRepository,
        CryptKeyInterface|string $publicKey,
        #[SensitiveParameter]
        private Key|string $encryptionKey
    ) {
        if ($publicKey instanceof CryptKeyInterface === false) {
            $publicKey = new CryptKey($publicKey);
        }

        JwtKey::assertCanVerify($publicKey);

        $this->publicKey = $publicKey;
    }

    public function setTokenRevocationHandler(TokenHandlerInterface $handler): void
    {
        $this->tokenRevocationHandler = $handler;
    }

    public function setTokenIntrospectionHandler(TokenHandlerInterface $handler): void
    {
        $this->tokenIntrospectionHandler = $handler;
    }

    /**
     * Let clients authenticate with a JWT that they sign with their private key (`private_key_jwt`, RFC 7523). Use the
     * same issuer and the same repository as for AuthorizationServer::setClientAssertionValidator(), or an assertion
     * could be used once at each of the two.
     *
     * If the authentication fails, the client only learns that it did. The reason is the message of the previous
     * exception.
     */
    public function setClientAssertionValidator(ClientAssertionValidator $clientAssertionValidator): void
    {
        $this->clientAssertionValidator = $clientAssertionValidator;
    }

    /**
     * Go on accepting refresh tokens that were encrypted with these keys, so that the encryption key
     * can be changed without ending every session. Use the same keys as for AuthorizationServer.
     *
     * Remove a key as soon as the last refresh token that was encrypted with it has expired, and right away if somebody
     * else may have it. All keys are tried for every invalid token, which takes long if they are strings instead of
     * Key objects.
     *
     * This applies to handlers that extend AbstractHandler.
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
    }

    protected function getTokenRevocationHandler(): TokenHandlerInterface
    {
        return $this->configureHandler($this->tokenRevocationHandler ??= new TokenRevocationHandler());
    }

    protected function getTokenIntrospectionHandler(): TokenHandlerInterface
    {
        return $this->configureHandler($this->tokenIntrospectionHandler ??= new TokenIntrospectionHandler());
    }

    private function configureHandler(TokenHandlerInterface $handler): TokenHandlerInterface
    {
        if ($this->clientAssertionValidator !== null) {
            // A handler that knows nothing about client assertions could let a client do without one
            if (!$handler instanceof ClientAssertionAwareInterface) {
                throw new LogicException(
                    'The token handler must implement ' . ClientAssertionAwareInterface::class
                    . ' to support client assertions'
                );
            }

            $handler->setClientAssertionValidator($this->clientAssertionValidator);
        }

        $handler->setClientRepository($this->clientRepository);
        $handler->setAccessTokenRepository($this->accessTokenRepository);
        $handler->setRefreshTokenRepository($this->refreshTokenRepository);
        $handler->setPublicKey($this->publicKey);
        $handler->setEmitter($this->getEmitter());
        $handler->setEncryptionKey($this->encryptionKey);
        $this->shareClockWith($handler);

        if ($this->previousEncryptionKeys !== null && $handler instanceof AbstractHandler) {
            $handler->setPreviousEncryptionKeys($this->previousEncryptionKeys);
        }

        return $handler;
    }

    /**
     * Respond to a token revocation request (RFC 7009).
     *
     * @throws OAuthServerException
     */
    public function respondToTokenRevocationRequest(
        ServerRequestInterface $request,
        ResponseInterface $response
    ): ResponseInterface {
        try {
            RepeatedParameters::refuseInBody($request);

            return $this->getTokenRevocationHandler()->respondToRequest($request, $response);
        } catch (OAuthServerException $exception) {
            throw $this->applyErrorHintOption($exception);
        }
    }

    /**
     * Respond to a token introspection request (RFC 7662).
     *
     * @throws OAuthServerException
     */
    public function respondToTokenIntrospectionRequest(
        ServerRequestInterface $request,
        ResponseInterface $response
    ): ResponseInterface {
        try {
            RepeatedParameters::refuseInBody($request);

            return $this->getTokenIntrospectionHandler()->respondToRequest($request, $response);
        } catch (OAuthServerException $exception) {
            throw $this->applyErrorHintOption($exception);
        }
    }
}
