<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ResourceRestrictedJwtProfileAccessTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;

use function array_map;
use function json_decode;
use function json_encode;
use function time;

use const JSON_THROW_ON_ERROR;

/**
 * An access token that cannot be issued must not cost the client its old tokens.
 */
class SelfCheckingAccessTokenTest extends TestCase
{
    /**
     * What was revoked and stored, in this order
     *
     * @var string[]
     */
    private array $changes = [];

    private CryptTraitStub $crypt;

    /**
     * The scopes of every access token that the repository created
     *
     * @var string[][]
     */
    private array $created = [];

    protected function setUp(): void
    {
        $this->crypt = new CryptTraitStub();
    }

    /**
     * @return iterable<string, array{Closure(JwtProfileAccessTokenEntity): mixed}>
     */
    public static function provideMistakes(): iterable
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier('réad');

        yield 'no issuer' => [static fn (JwtProfileAccessTokenEntity $token) => $token->setIssuer('')];
        yield 'no audience' => [static fn (JwtProfileAccessTokenEntity $token) => $token->setDefaultAudience()];
        yield 'invalid scope' => [static fn (JwtProfileAccessTokenEntity $token) => $token->addScope($scope)];
        yield 'reserved claim' => [static fn (JwtProfileAccessTokenEntity $token) => $token->extraClaims = ['iss' => 'x']];
        yield 'invalid claim' => [static fn (JwtProfileAccessTokenEntity $token) => $token->extraClaims = ['x' => "\xFF"]];
    }

    /**
     * @param Closure(JwtProfileAccessTokenEntity): mixed $makeMistake
     */
    #[DataProvider('provideMistakes')]
    public function testNothingIsRevokedOrStored(Closure $makeMistake): void
    {
        $server = $this->createServer($makeMistake);
        $requests = [
            ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()],
            ['grant_type' => 'client_credentials'],
            ['grant_type' => 'password', 'username' => 'u', 'password' => 'p'],
            ['grant_type' => 'authorization_code', 'code' => $this->createAuthCode()],
            ['grant_type' => 'urn:ietf:params:oauth:grant-type:device_code', 'device_code' => 'device-code'],
        ];

        foreach ($requests as $body) {
            try {
                $this->requestToken($server, $body);
                self::fail('The token was issued');
            } catch (LogicException) {
                self::assertSame([], $this->changes);
            }
        }
    }

    public function testRefreshWithoutMistake(): void
    {
        $response = $this->requestToken(
            $this->createServer(static fn () => null),
            ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()]
        );

        self::assertArrayHasKey('refresh_token', $response);
        self::assertSame(['revoke old-at', 'revoke old-rt', 'store access token', 'store refresh token'], $this->changes);
    }

    public function testRefreshUsesTheAccessTokenThatWasChecked(): void
    {
        $this->requestToken(
            $this->createServer(static fn () => null),
            ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()]
        );

        self::assertSame([[]], $this->created);
    }

    public function testOverrideOfIssueAccessTokenCanChangeTheScopes(): void
    {
        $refreshTokens = self::createStub(RefreshTokenRepositoryInterface::class);
        $grant = new class ($refreshTokens) extends RefreshTokenGrant {
            /**
             * @param ScopeEntityInterface[] $scopes
             */
            protected function issueAccessToken(
                DateInterval $accessTokenTTL,
                ClientEntityInterface $client,
                ?string $userIdentifier,
                array $scopes = []
            ): AccessTokenEntityInterface {
                $scope = new ScopeEntity();
                $scope->setIdentifier('added');

                return parent::issueAccessToken($accessTokenTTL, $client, $userIdentifier, [$scope]);
            }
        };
        $server = $this->createServer(static fn () => null);
        $server->enableGrantType($grant);

        $this->requestToken($server, ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()]);

        self::assertSame([[], ['added']], $this->created);
    }

    public function testRequestedResourceReplacesTheAudience(): void
    {
        $response = $this->requestToken(
            $this->createServer(static fn (JwtProfileAccessTokenEntity $token) => $token->setDefaultAudience()),
            [
                'grant_type' => 'refresh_token',
                'refresh_token' => $this->createRefreshToken(['https://requested.example.com/']),
            ]
        );

        self::assertArrayHasKey('access_token', $response);
        self::assertContains('store refresh token', $this->changes);
    }

    public function testAudienceBeyondTheResourcesDoesNotUseUpTheRefreshToken(): void
    {
        $entity = new class () extends ResourceRestrictedJwtProfileAccessTokenEntity {
            /**
             * @return string[]
             */
            public function getAudience(): array
            {
                return ['https://a.example.com/', 'https://payments.example.com/'];
            }
        };
        $server = $this->createServer(static fn () => null, $entity::class);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('must respect getResources()');

        try {
            $this->requestToken($server, [
                'grant_type' => 'refresh_token',
                'refresh_token' => $this->createRefreshToken(['https://a.example.com/']),
            ]);
        } finally {
            self::assertSame([], $this->changes);
        }
    }

    private function createAuthCode(): string
    {
        return $this->crypt->doEncrypt(json_encode([
            'client_id'    => 'foo',
            'auth_code_id' => 'code',
            'scopes'       => [],
            'user_id'      => '123',
            'expire_time'  => time() + 3600,
            'redirect_uri' => null,
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @param string[] $resources
     */
    private function createRefreshToken(array $resources = []): string
    {
        return $this->crypt->doEncrypt(json_encode([
            'client_id'        => 'foo',
            'refresh_token_id' => 'old-rt',
            'access_token_id'  => 'old-at',
            'scopes'           => [],
            'user_id'          => '123',
            'expire_time'      => time() + 3600,
            'resources'        => $resources,
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<string, string> $body
     *
     * @return array<array-key, mixed>
     */
    private function requestToken(AuthorizationServer $server, array $body): array
    {
        $response = $server->respondToAccessTokenRequest(
            (new ServerRequest())->withParsedBody($body + ['client_id' => 'foo', 'client_secret' => 'bar']),
            new Response()
        );

        return (array) json_decode((string) $response->getBody(), true);
    }

    /**
     * @param Closure(JwtProfileAccessTokenEntity): mixed                 $configure
     * @param class-string<ResourceRestrictedJwtProfileAccessTokenEntity> $entityClass
     */
    private function createServer(
        Closure $configure,
        string $entityClass = ResourceRestrictedJwtProfileAccessTokenEntity::class
    ): AuthorizationServer {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $client->setConfidential();

        $clients = self::createStub(ClientRepositoryInterface::class);
        $clients->method('getClientEntity')->willReturn($client);
        $clients->method('validateClient')->willReturn(true);

        $accessTokens = self::createStub(AccessTokenRepositoryInterface::class);
        $accessTokens->method('getNewToken')->willReturnCallback(
            function (ClientEntity $client, array $scopes) use ($configure, $entityClass): AccessTokenEntityInterface {
                $this->created[] = array_map(static fn (ScopeEntity $scope): string => $scope->getIdentifier(), $scopes);
                $accessToken = new $entityClass();
                $accessToken->setClient($client);
                $accessToken->setIssuer('https://as.example.com/');
                $accessToken->setDefaultAudience('https://api.example.com/');
                $configure($accessToken);

                return $accessToken;
            }
        );
        $accessTokens->method('persistNewAccessToken')->willReturnCallback(function (): void {
            $this->changes[] = 'store access token';
        });
        $accessTokens->method('revokeAccessToken')->willReturnCallback(function (string $id): void {
            $this->changes[] = 'revoke ' . $id;
        });

        $scopes = self::createStub(ScopeRepositoryInterface::class);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $refreshTokens = self::createStub(RefreshTokenRepositoryInterface::class);
        $refreshTokens->method('getNewRefreshToken')->willReturnCallback(static fn () => new RefreshTokenEntity());
        $refreshTokens->method('persistNewRefreshToken')->willReturnCallback(function (): void {
            $this->changes[] = 'store refresh token';
        });
        $refreshTokens->method('revokeRefreshToken')->willReturnCallback(function (string $id): void {
            $this->changes[] = 'revoke ' . $id;
        });

        $users = self::createStub(UserRepositoryInterface::class);
        $users->method('getUserEntityByUserCredentials')->willReturn(new UserEntity());

        $key = $this->crypt->getKey();
        self::assertNotNull($key);

        $server = new AuthorizationServer($clients, $accessTokens, $scopes, 'file://' . __DIR__ . '/../Stubs/private.key', $key);
        $server->enableGrantType(new ClientCredentialsGrant(), new DateInterval('PT1H'));

        /** @var AuthCodeClaimRepositoryInterface&AuthCodeRepositoryInterface&Stub $codes */
        $codes = self::createStubForIntersectionOfInterfaces([
            AuthCodeRepositoryInterface::class,
            AuthCodeClaimRepositoryInterface::class,
        ]);
        $codes->method('claimAuthCode')->willReturnCallback(function (string $id): bool {
            $this->changes[] = 'claim ' . $id;

            return true;
        });
        $server->enableGrantType(new AuthCodeGrant($codes, $refreshTokens, new DateInterval('PT10M')));

        $deviceCode = new DeviceCodeEntity();
        $deviceCode->setIdentifier('device-code');
        $deviceCode->setClient($client);
        $deviceCode->setUserIdentifier('123');
        $deviceCode->setUserApproved(true);
        $deviceCode->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        /** @var DeviceCodeClaimRepositoryInterface&DeviceCodeRepositoryInterface&Stub $deviceCodes */
        $deviceCodes = self::createStubForIntersectionOfInterfaces([
            DeviceCodeRepositoryInterface::class,
            DeviceCodeClaimRepositoryInterface::class,
        ]);
        $deviceCodes->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCode);
        $deviceCodes->method('claimDeviceCode')->willReturnCallback(function (string $id): bool {
            $this->changes[] = 'claim ' . $id;

            return true;
        });
        $server->enableGrantType(
            new DeviceCodeGrant($deviceCodes, $refreshTokens, new DateInterval('PT10M'), 'https://as.example.com/device')
        );
        $server->enableGrantType(new PasswordGrant($users, $refreshTokens));
        $server->enableGrantType(new RefreshTokenGrant($refreshTokens));

        return $server;
    }
}
