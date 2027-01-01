<?php

declare(strict_types=1);

namespace LeagueTests;

use DateInterval;
use DateTimeImmutable;
use Defuse\Crypto\Key;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\Traits\AuthenticationContextAwareTrait;
use League\OAuth2\Server\Entities\Traits\DPoPBoundTokenTrait;
use League\OAuth2\Server\Entities\Traits\ResourceRestrictedTokenTrait;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

use function array_diff_key;
use function json_encode;
use function str_repeat;

use const JSON_THROW_ON_ERROR;

/**
 * Authorization codes and refresh tokens that an application builds itself must have the DPoP key, the resources and the
 * authentication context. None of the checks may get in the way of another one.
 */
class PayloadGuardsTest extends TestCase
{
    private const RESOURCE = 'https://api.example.com/';

    #[TestWith([null, null])]
    #[TestWith(['dpop_jkt', 'getAuthCodeBinding()'])]
    #[TestWith(['resources', 'getAuthorizedResources()'])]
    #[TestWith(['authentication_context', 'getVerifiedAuthenticationContext()'])]
    public function testAuthorizationCode(?string $missing, ?string $message): void
    {
        $grant = new class ($this->createMock(AuthCodeRepositoryInterface::class), $this->createMock(RefreshTokenRepositoryInterface::class), new DateInterval('PT10M')) extends AuthCodeGrant {
            public ?string $missing = null;

            public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
            {
                $payload = [
                    'auth_code_id' => 'code',
                    'resources' => $this->getAuthorizedResources($authorizationRequest),
                    ...$this->getAuthCodeBinding($authorizationRequest),
                    ...$this->getVerifiedAuthenticationContext($authorizationRequest)?->toPayload() ?? [],
                ];
                $response = new RedirectResponse();
                $response->setRedirectUri('https://client.example.com/cb?code=' . $this->encrypt(
                    json_encode(array_diff_key($payload, [(string) $this->missing => true]), JSON_THROW_ON_ERROR)
                ));

                return $response;
            }
        };
        $grant->missing = $missing;
        $grant->enableStepUpAuthentication();

        $client = new ClientEntity();
        $client->setIdentifier('client');
        $client->setRedirectUri('https://client.example.com/cb');
        $clients = $this->createMock(ClientRepositoryInterface::class);
        $clients->method('getClientEntity')->willReturn($client);
        $accessTokens = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokens->method('getNewToken')->willReturnCallback(self::createAccessToken(...));

        $server = new AuthorizationServer(
            $clients,
            $accessTokens,
            $this->createMock(ScopeRepositoryInterface::class),
            'file://' . __DIR__ . '/Stubs/private.key',
            Key::createNewRandomKey()
        );
        $server->enableGrantType($grant);
        $server->enableDPoP(new DPoPProofValidator(new InMemoryDPoPProofRepository(), 'https://as.example.com'));

        $request = $server->validateAuthorizationRequest((new ServerRequest())->withQueryParams([
            'response_type' => 'code',
            'client_id' => 'client',
            'code_challenge' => str_repeat('a', 43),
            'dpop_jkt' => (new DPoPKey())->getThumbprint(),
            'resource' => self::RESOURCE,
            'acr_values' => 'mfa',
        ]));
        self::assertInstanceOf(AuthorizationRequest::class, $request);
        $request->setUser(new UserEntity());
        $request->setAuthorizationApproved(true);
        $request->setAuthenticationContext(new AuthenticationContext('mfa', new DateTimeImmutable()));

        if ($message !== null) {
            $this->expectException(LogicException::class);
            $this->expectExceptionMessage($message);
        }

        self::assertSame(302, $server->completeAuthorizationRequest($request, new Response())->getStatusCode());
    }

    #[TestWith([null, null])]
    #[TestWith(['dpop_jkt', 'getRefreshTokenBinding()'])]
    #[TestWith(['resources', 'getRefreshTokenResources()'])]
    #[TestWith(['authentication_context', 'getRefreshTokenAuthenticationContext()'])]
    public function testRefreshToken(?string $missing, ?string $message): void
    {
        $response = new class () extends BearerTokenResponse {
            public ?string $missing = null;

            public function generateHttpResponse(ResponseInterface $response): ResponseInterface
            {
                $payload = [
                    'refresh_token_id' => 'refresh-token',
                    'resources' => $this->getRefreshTokenResources(),
                    ...$this->getRefreshTokenBinding(),
                    ...$this->getRefreshTokenAuthenticationContext(),
                ];
                $response->getBody()->write(
                    $this->encrypt(json_encode(array_diff_key($payload, [(string) $this->missing => true]), JSON_THROW_ON_ERROR))
                );

                return $response;
            }
        };
        $response->missing = $missing;

        $client = new ClientEntity();
        $client->setIdentifier('client');
        $accessToken = self::createAccessToken($client);
        $accessToken->setIdentifier('access-token');
        $accessToken->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $accessToken->setPrivateKey(new CryptKey('file://' . __DIR__ . '/Stubs/private.key'));
        $accessToken->setResources([self::RESOURCE]);
        $accessToken->setDPoPKeyThumbprint('thumbprint');
        $accessToken->setAuthenticationContext(new AuthenticationContext('mfa', new DateTimeImmutable()));

        $response->setEncryptionKey(Key::createNewRandomKey());
        $response->setDPoPKeyThumbprint('thumbprint');
        $response->setAccessToken($accessToken);
        $response->setRefreshToken(new RefreshTokenEntity());

        if ($message !== null) {
            $this->expectException(LogicException::class);
            $this->expectExceptionMessage($message);
        }

        self::assertNotSame('', (string) $response->generateHttpResponse(new Response())->getBody());
    }

    private static function createAccessToken(
        ClientEntityInterface $client
    ): AccessTokenEntity&AuthenticationContextAwareInterface&DPoPBoundTokenInterface&ResourceRestrictedTokenInterface {
        $accessToken = new class () extends AccessTokenEntity implements AuthenticationContextAwareInterface, DPoPBoundTokenInterface, ResourceRestrictedTokenInterface {
            use AuthenticationContextAwareTrait;
            use DPoPBoundTokenTrait;
            use ResourceRestrictedTokenTrait;
        };
        $accessToken->setClient($client);

        return $accessToken;
    }
}
