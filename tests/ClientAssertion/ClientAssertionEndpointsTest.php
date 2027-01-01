<?php

declare(strict_types=1);

namespace LeagueTests\ClientAssertion;

use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\ClientAssertion\ClientAssertionValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\Handlers\TokenHandlerInterface;
use League\OAuth2\Server\Handlers\TokenRevocationHandler;
use League\OAuth2\Server\Metadata\AuthorizationServerMetadata;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenType;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\ClientAssertionClientEntity;
use LeagueTests\Stubs\ClientAssertionRepository;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\DPoPAccessTokenEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\ExchangedAccessTokenEntity;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\Stubs\PushedAuthorizationRequestRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\TokenExchangePolicy;
use LeagueTests\TokenExchange\JwtFactory;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function array_unique;
use function base64_encode;
use function json_decode;
use function json_encode;
use function time;

use const JSON_THROW_ON_ERROR;

/**
 * Client assertions at every endpoint that authenticates clients, and together with the other features.
 */
class ClientAssertionEndpointsTest extends TestCase
{
    private const ISSUER = 'https://as.example';
    private const PUBLIC_KEY = 'file://' . __DIR__ . '/../Stubs/public.key';
    private const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    private const TYPE = ['client_assertion_type' => ClientAssertionValidator::ASSERTION_TYPE];

    private const ENDPOINTS = [
        'token', 'token exchange', 'device authorization', 'pushed authorization request', 'revocation', 'introspection',
    ];

    private static DPoPKey $key;

    private ClientAssertionRepository $assertionRepository;
    private PushedAuthorizationRequestRepository $pushedRequests;
    private InMemoryDPoPProofRepository $proofRepository;

    private int $events = 0;
    private bool $isSecretChecked = false;
    private bool $isTokenRevoked = false;

    public static function setUpBeforeClass(): void
    {
        self::$key = new DPoPKey('ES256');
    }

    protected function setUp(): void
    {
        $this->assertionRepository = new ClientAssertionRepository();
        $this->pushedRequests = new PushedAuthorizationRequestRepository();
        $this->proofRepository = new InMemoryDPoPProofRepository();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function endpointProvider(): iterable
    {
        foreach (self::ENDPOINTS as $endpoint) {
            yield $endpoint => [$endpoint];
        }
    }

    #[DataProvider('endpointProvider')]
    public function testAcceptsAssertionOnce(string $endpoint): void
    {
        $request = self::createRequest(self::withAssertion());
        $response = $this->send($endpoint, $request);

        match ($endpoint) {
            'revocation' => self::assertTrue($this->isTokenRevoked),
            'introspection' => self::assertTrue(self::decode($response)['active']),
            'device authorization' => self::assertArrayHasKey('device_code', self::decode($response)),
            'pushed authorization request' => self::assertArrayHasKey('request_uri', self::decode($response)),
            default => self::assertArrayHasKey('access_token', self::decode($response)),
        };

        self::assertCount(1, $this->assertionRepository->claimed);
        self::assertFalse($this->isSecretChecked);
        self::assertSame(0, $this->events);

        // At no endpoint again
        $this->isTokenRevoked = false;

        foreach (self::ENDPOINTS as $otherEndpoint) {
            self::assertSame('The client assertion has been used before', $this->assertRefused($otherEndpoint, $request)->getPrevious()?->getMessage());
        }
    }

    #[DataProvider('endpointProvider')]
    public function testRefusesDowngradesAndUnusableAssertions(string $endpoint): void
    {
        $basic = 'Basic ' . base64_encode('keys:secret');

        // A client with keys can use nothing else
        $this->assertRefused($endpoint, self::createRequest([]));
        $this->assertRefused($endpoint, self::createRequest(['client_secret' => 'secret']));
        $this->assertRefused($endpoint, self::createRequest([])->withHeader('Authorization', $basic));
        $this->assertRefused($endpoint, self::createRequest(['client_id' => 'no-keys', 'client_secret' => 'secret']));
        $this->assertRefused($endpoint, self::createRequest(['client_id' => 'public-with-keys']));

        // Two methods
        $this->assertRefused($endpoint, self::createRequest(['client_secret' => 'secret'] + self::withAssertion()));
        $this->assertRefused($endpoint, self::createRequest(self::withAssertion())->withHeader('Authorization', $basic));

        // An assertion that proves nothing, next to a client that could do without
        foreach (['x', ['x'], self::createAssertion('keys', new DPoPKey('ES256'))] as $assertion) {
            $this->assertRefused($endpoint, self::createRequest(['client_assertion' => $assertion] + self::TYPE));
            $this->assertRefused($endpoint, self::createRequest(['client_id' => 'public', 'client_assertion' => $assertion] + self::TYPE));
        }

        $this->assertRefused($endpoint, self::createRequest(['client_id' => 'public', 'client_assertion' => self::createAssertion('keys')]));
        $this->assertRefused($endpoint, self::createRequest(['client_id' => 'public'] + self::withAssertion()));
        $this->assertRefused($endpoint, self::createRequest(['client_assertion' => self::createAssertion('keys', null, 'https://as.example/token')] + self::TYPE));
    }

    #[DataProvider('endpointProvider')]
    public function testRefusesAssertionsIfTheyAreNotEnabled(string $endpoint): void
    {
        foreach (['keys', 'public', 'secret'] as $clientId) {
            $request = self::createRequest(['client_id' => $clientId] + self::withAssertion());
            self::assertSame('Client assertions are not supported', $this->assertRefused($endpoint, $request, false)->getPrevious()?->getMessage());
        }

        $this->assertRefused($endpoint, self::createRequest(['client_secret' => 'secret']), false);
        $this->assertRefused($endpoint, self::createRequest([]), false);
    }

    #[DataProvider('endpointProvider')]
    public function testOtherClientsCanStillUseTheirSecret(string $endpoint): void
    {
        $this->send($endpoint, self::createRequest(['client_id' => 'secret', 'client_secret' => 'secret']));

        self::assertTrue($this->isSecretChecked);
        self::assertSame(0, $this->events);
    }

    /**
     * Anyone can name a client in an assertion, and must not learn anything about it.
     */
    #[DataProvider('endpointProvider')]
    public function testClientsCannotBeProbed(string $endpoint): void
    {
        $bodies = [];

        foreach (['keys', 'no-keys', 'public', 'secret', 'unknown'] as $clientId) {
            $exception = $this->assertRefused($endpoint, self::createRequest([
                'client_id' => $clientId,
                'client_assertion' => self::createAssertion($clientId, new DPoPKey('ES256')),
            ] + self::TYPE));
            $bodies[] = (string) $exception->generateHttpResponse(new Response())->getBody();
        }

        self::assertCount(1, array_unique($bodies));
    }

    /**
     * Some clients send the parameters of the token request as well. They do not turn it into one.
     */
    public function testPushedRequestWithGrantType(): void
    {
        $request = self::createRequest(['grant_type' => 'authorization_code', 'response_type' => 'code'] + self::withAssertion());

        self::assertSame(201, $this->send('pushed authorization request', $request)->getStatusCode());
    }

    /**
     * Handlers that existed before client assertions may check the secret themselves.
     */
    public function testHandlerThatDoesNotCallValidateClientRefusesDowngrades(): void
    {
        $server = $this->createTokenServer();
        $server->setTokenRevocationHandler(new class () extends TokenRevocationHandler {
            protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
            {
                [$clientId, $clientSecret] = $this->getClientCredentials($request);
                $client = $this->getClientEntityOrFail($clientId, $request);

                return $this->clientRepository->validateClient($clientId, $clientSecret, null)
                    ? $client
                    : throw OAuthServerException::invalidClient($request);
            }
        });
        $token = ['token' => JwtFactory::create(['aud' => 'keys'])];

        foreach ([[], self::withAssertion()] as $assertion) {
            try {
                $server->respondToTokenRevocationRequest(
                    self::createRequest($token + ['client_secret' => 'secret'] + $assertion),
                    new Response()
                );
                self::fail('The secret was accepted');
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_client', $exception->getErrorType());
                self::assertFalse($this->isSecretChecked);
                self::assertFalse($this->isTokenRevoked);
            }
        }

        $token = ['token' => JwtFactory::create(['aud' => 'secret'])];
        $server->respondToTokenRevocationRequest(self::createRequest($token + ['client_id' => 'secret', 'client_secret' => 'secret']), new Response());
        self::assertTrue($this->isTokenRevoked);
    }

    public function testAssertionIsNotStoredWithPushedRequest(): void
    {
        $this->send('pushed authorization request', self::createRequest(self::withAssertion()));

        $payload = json_encode($this->pushedRequests->payloads, JSON_THROW_ON_ERROR);
        self::assertStringContainsString('response_type=code', $payload);
        self::assertStringNotContainsString('assertion', $payload);
    }

    /**
     * Both are signed by the client, and it may even use the same key for them.
     */
    public function testTogetherWithDPoP(): void
    {
        $proof = self::$key->createProof('POST', self::ISSUER . '/token');
        $request = self::createRequest(self::withAssertion())->withHeader('DPoP', $proof);

        self::assertSame('DPoP', self::decode($this->send('token', $request))['token_type']);

        $this->assertRefused('token', self::createRequest(['client_assertion' => $proof] + self::TYPE));

        // A proof cannot be turned into an assertion with additional claims either
        $proof = self::$key->createProof('POST', self::ISSUER . '/token', [
            'iss' => 'keys', 'sub' => 'keys', 'aud' => self::ISSUER, 'exp' => time() + 60,
        ]);
        $exception = $this->assertRefused('token', self::createRequest(['client_assertion' => $proof] + self::TYPE));
        self::assertSame('The JWT is not a client assertion according to its `typ`', $exception->getPrevious()?->getMessage());

        try {
            $this->send('token', self::createRequest(self::withAssertion())->withHeader('DPoP', self::createAssertion('keys')));
            self::fail('The assertion was accepted as a proof');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_dpop_proof', $exception->getErrorType());
        }
    }

    public function testMetadata(): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer($this->createServer(), self::ISSUER)
            ->setAuthorizationEndpoint(self::ISSUER . '/authorize')
            ->setTokenEndpoint(self::ISSUER . '/token')
            ->jsonSerialize();

        self::assertSame(
            ['client_secret_basic', 'client_secret_post', 'none', 'private_key_jwt'],
            $metadata['token_endpoint_auth_methods_supported']
        );
        self::assertSame(['ES256', 'RS256'], $metadata['token_endpoint_auth_signing_alg_values_supported']);

        $metadata = AuthorizationServerMetadata::fromAuthorizationServer($this->createServer(false), self::ISSUER)
            ->setAuthorizationEndpoint(self::ISSUER . '/authorize')
            ->setTokenEndpoint(self::ISSUER . '/token')
            ->jsonSerialize();

        self::assertNotContains('private_key_jwt', $metadata['token_endpoint_auth_methods_supported']);
        self::assertArrayNotHasKey('token_endpoint_auth_signing_alg_values_supported', $metadata);

        $this->expectException(LogicException::class);
        AuthorizationServerMetadata::fromAuthorizationServer($this->createServer(), self::ISSUER . '/');
    }

    public function testRefusesTokenHandlerWithoutSupport(): void
    {
        $handler = $this->createMock(TokenHandlerInterface::class);
        $handler->expects(self::never())->method('respondToRequest');

        $server = $this->createTokenServer();
        $server->setTokenRevocationHandler($handler);

        $this->expectException(LogicException::class);
        $server->respondToTokenRevocationRequest(self::createRequest(self::withAssertion()), new Response());
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private static function createRequest(array $parameters): ServerRequestInterface
    {
        return (new ServerRequest(uri: self::ISSUER . '/token', method: 'POST'))
            ->withParsedBody($parameters + ['client_id' => 'keys']);
    }

    /**
     * @return array<string, mixed>
     */
    private static function withAssertion(): array
    {
        return ['client_assertion' => self::createAssertion('keys')] + self::TYPE;
    }

    private static function createAssertion(string $clientId, ?DPoPKey $key = null, string $audience = self::ISSUER): string
    {
        static $id = 0;

        return ($key ?? self::$key)->createRawProof('{"alg":"ES256"}', json_encode([
            'iss' => $clientId,
            'sub' => $clientId,
            'aud' => $audience,
            'exp' => time() + 60,
            'jti' => 'id-' . ++$id,
        ], JSON_THROW_ON_ERROR));
    }

    private function send(string $endpoint, ServerRequestInterface $request, bool $isEnabled = true): ResponseInterface
    {
        $accessToken = JwtFactory::create(['aud' => ((array) $request->getParsedBody())['client_id']]);
        $request = $request->withParsedBody((array) $request->getParsedBody() + match ($endpoint) {
            'token' => ['grant_type' => 'client_credentials'],
            'token exchange' => [
                'grant_type' => self::EXCHANGE,
                'subject_token' => $accessToken,
                'subject_token_type' => TokenType::ACCESS_TOKEN,
            ],
            'pushed authorization request' => ['response_type' => 'code'],
            'revocation', 'introspection' => ['token' => $accessToken],
            default => [],
        });

        return match ($endpoint) {
            'device authorization' => $this->createServer($isEnabled)->respondToDeviceAuthorizationRequest($request, new Response()),
            'pushed authorization request' => $this->createServer($isEnabled)->respondToPushedAuthorizationRequest($request, new Response()),
            'revocation' => $this->createTokenServer($isEnabled)->respondToTokenRevocationRequest($request, new Response()),
            'introspection' => $this->createTokenServer($isEnabled)->respondToTokenIntrospectionRequest($request, new Response()),
            default => $this->createServer($isEnabled)->respondToAccessTokenRequest($request, new Response()),
        };
    }

    private function assertRefused(string $endpoint, ServerRequestInterface $request, bool $isEnabled = true): OAuthServerException
    {
        $this->events = 0;
        $this->isSecretChecked = false;
        $claimed = $this->assertionRepository->claimed;

        try {
            $this->send($endpoint, $request, $isEnabled);
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_client', $exception->getErrorType());
            self::assertNull($exception->getHint(), 'The client must not learn the reason');
            self::assertSame(401, $exception->getHttpStatusCode());
            self::assertSame(1, $this->events, 'The event must be emitted exactly once');
            self::assertFalse($this->isSecretChecked, 'The secret must not even be looked at');
            self::assertFalse($this->isTokenRevoked);
            self::assertSame($claimed, $this->assertionRepository->claimed);

            return $exception;
        }

        self::fail('The request was accepted');
    }

    /**
     * @return array<string, mixed>
     */
    private static function decode(ResponseInterface $response): array
    {
        return (array) json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
    }

    private function createClientRepository(): ClientRepositoryInterface
    {
        $clients = [
            'keys' => new ClientAssertionClientEntity('keys', [self::$key->jwk]),
            'no-keys' => new ClientAssertionClientEntity('no-keys', []),
            'public-with-keys' => new ClientAssertionClientEntity('public-with-keys', [self::$key->jwk], false),
            'public' => new ClientEntity(),
            'secret' => new ClientEntity(),
        ];
        $clients['public']->setIdentifier('public');
        $clients['secret']->setIdentifier('secret');
        $clients['secret']->setRedirectUri('https://client.example/callback');
        $clients['secret']->setConfidential();

        $repository = $this->createMock(ClientRepositoryInterface::class);
        $repository->method('getClientEntity')->willReturnCallback(static fn (string $id) => $clients[$id] ?? null);
        $repository->method('validateClient')->willReturnCallback(fn (): bool => $this->isSecretChecked = true);

        return $repository;
    }

    private function createAccessTokenRepository(): AccessTokenRepositoryInterface
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->method('getNewToken')->willReturnCallback(
            static function (ClientEntity $client, array $scopes, ?string $userIdentifier): ExchangedAccessTokenEntity|DPoPAccessTokenEntity {
                // The stub for token exchange does not support DPoP
                $token = $userIdentifier === null ? new DPoPAccessTokenEntity() : new ExchangedAccessTokenEntity();
                $token->setClient($client);

                if ($userIdentifier !== null && $userIdentifier !== '') {
                    $token->setUserIdentifier($userIdentifier);
                }

                return $token;
            }
        );
        $repository->method('revokeAccessToken')->willReturnCallback(function (): void {
            $this->isTokenRevoked = true;
        });

        return $repository;
    }

    private function createServer(bool $isEnabled = true): AuthorizationServer
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier('read');
        $scopes = $this->createMock(ScopeRepositoryInterface::class);
        $scopes->method('getScopeEntityByIdentifier')->willReturn($scope);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $deviceCodes = $this->createMock(DeviceCodeRepositoryInterface::class);
        $deviceCodes->method('getNewDeviceCode')->willReturnCallback(static fn () => new DeviceCodeEntity());
        $refreshTokens = $this->createMock(RefreshTokenRepositoryInterface::class);

        $server = new AuthorizationServer(
            $this->createClientRepository(),
            $this->createAccessTokenRepository(),
            $scopes,
            new CryptKey('file://' . __DIR__ . '/../Stubs/private.key', null, false),
            'key'
        );
        $server->setDefaultScope('read');
        $server->enableDPoP(new DPoPProofValidator($this->proofRepository, self::ISSUER));
        $server->enablePushedAuthorizationRequests($this->pushedRequests);
        $server->getEmitter()->subscribeTo(RequestEvent::CLIENT_AUTHENTICATION_FAILED, function (): void {
            ++$this->events;
        });

        $exchange = new TokenExchangeGrant(new TokenExchangePolicy(static fn () => TokenExchangeApproval::delegation()));
        $exchange->enableSubjectTokenType(
            TokenType::ACCESS_TOKEN,
            new IssuedAccessTokenValidator($this->createAccessTokenRepository(), self::PUBLIC_KEY)
        );
        // Even if public clients may use the grant
        $exchange->allowPublicClients();

        $interval = new DateInterval('PT1M');
        $authCode = new AuthCodeGrant($this->createMock(AuthCodeRepositoryInterface::class), $refreshTokens, $interval);
        $authCode->disableRequireCodeChallengeForPublicClients();

        $server->enableGrantType($authCode);
        $server->enableGrantType(new ClientCredentialsGrant());
        $server->enableGrantType(new DeviceCodeGrant($deviceCodes, $refreshTokens, $interval, self::ISSUER . '/device'));
        $server->enableGrantType($exchange);

        if ($isEnabled) {
            $server->setClientAssertionValidator($this->createValidator());
        }

        return $server;
    }

    private function createTokenServer(bool $isEnabled = true): TokenServer
    {
        $server = new TokenServer(
            $this->createClientRepository(),
            $this->createAccessTokenRepository(),
            $this->createMock(RefreshTokenRepositoryInterface::class),
            self::PUBLIC_KEY,
            'key'
        );
        $server->getEmitter()->subscribeTo(RequestEvent::CLIENT_AUTHENTICATION_FAILED, function (): void {
            ++$this->events;
        });

        if ($isEnabled) {
            $server->setClientAssertionValidator($this->createValidator());
        }

        return $server;
    }

    private function createValidator(): ClientAssertionValidator
    {
        return new ClientAssertionValidator(self::ISSUER, $this->assertionRepository);
    }
}
