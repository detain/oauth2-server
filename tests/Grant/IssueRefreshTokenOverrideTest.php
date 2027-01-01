<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\AuthenticationContextAwareTrait;
use League\OAuth2\Server\Entities\Traits\DPoPBoundTokenTrait;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\Stubs\InMemoryRefreshTokenRepository;
use LeagueTests\Stubs\ResourceRestrictedAccessTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use PHPUnit\Framework\TestCase;

use function base64_decode;
use function bin2hex;
use function explode;
use function json_decode;
use function json_encode;
use function random_bytes;
use function strtr;
use function time;

use const JSON_THROW_ON_ERROR;

/**
 * Applications override issueRefreshToken(), for example to issue no refresh token in some cases. The overrides in this test
 * have the signature of version 9.5.0, so that PHP cannot load them if it changes.
 */
class IssueRefreshTokenOverrideTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    private CryptTraitStub $crypt;

    private DPoPKey $key;

    /**
     * @var array<string, mixed>
     */
    private array $original;

    protected function setUp(): void
    {
        $this->crypt = new CryptTraitStub();
        $this->key = new DPoPKey();
        $this->original = [
            'scopes' => ['read', 'write'],
            'dpop_jkt' => $this->key->getThumbprint(),
            'resources' => ['https://api.example.com/', 'https://files.example.com/'],
            'authentication_context' => ['acr' => 'mfa', 'auth_time' => 1700000000],
        ];
    }

    public function testOverrideThatCreatesTheTokenItself(): void
    {
        // As in version 9.5.0
        $grant = new class (new InMemoryRefreshTokenRepository()) extends RefreshTokenGrant {
            protected function issueRefreshToken(AccessTokenEntityInterface $accessToken): ?RefreshTokenEntityInterface
            {
                $refreshToken = $this->refreshTokenRepository->getNewRefreshToken();

                if ($refreshToken !== null) {
                    $refreshToken->setExpiryDateTime((new DateTimeImmutable())->add($this->refreshTokenTTL));
                    $refreshToken->setAccessToken($accessToken);
                    $refreshToken->setIdentifier($this->generateUniqueIdentifier());
                    $this->refreshTokenRepository->persistNewRefreshToken($refreshToken);
                }

                return $refreshToken;
            }
        };

        // The access token has less than the original grant, but the refresh token must lose nothing
        self::assertSame($this->original, $this->refresh($grant));
    }

    public function testOverrideThatCallsTheParent(): void
    {
        $grant = new class (new InMemoryRefreshTokenRepository()) extends RefreshTokenGrant {
            public bool $isAllowed = true;

            protected function issueRefreshToken(AccessTokenEntityInterface $accessToken): ?RefreshTokenEntityInterface
            {
                return $this->isAllowed ? parent::issueRefreshToken($accessToken) : null;
            }
        };

        self::assertSame($this->original, $this->refresh($grant));

        $grant->isAllowed = false;

        self::assertNull($this->refresh($grant));
    }

    public function testOverrideThatReducesTheScopes(): void
    {
        foreach (['read', 'write'] as $scope) {
            $grant = new class (new InMemoryRefreshTokenRepository()) extends RefreshTokenGrant {
                public string $scope = '';

                protected function issueRefreshToken(AccessTokenEntityInterface $accessToken): ?RefreshTokenEntityInterface
                {
                    $refreshToken = parent::issueRefreshToken($accessToken);
                    $refreshToken?->setScopeIdentifiers([$this->scope]);

                    return $refreshToken;
                }
            };
            $grant->scope = $scope;

            self::assertSame([$scope], $this->refresh($grant)['scopes'] ?? null);
        }
    }

    /**
     * Use a refresh token for an access token with fewer scopes and resources.
     *
     * @return array<string, mixed>|null What the new refresh token has of the original grant
     */
    private function refresh(RefreshTokenGrant $grant): ?array
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $clients = self::createStub(ClientRepositoryInterface::class);
        $clients->method('getClientEntity')->willReturn($client);

        $accessTokens = self::createStub(AccessTokenRepositoryInterface::class);
        $accessTokens->method('getNewToken')->willReturnCallback(self::createAccessToken(...));

        $scopes = self::createStub(ScopeRepositoryInterface::class);
        $scope = new ScopeEntity();
        $scope->setIdentifier('read');
        $scopes->method('getScopeEntityByIdentifier')->willReturn($scope);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $encryptionKey = $this->crypt->getKey();
        self::assertNotNull($encryptionKey);

        $server = new AuthorizationServer(
            $clients,
            $accessTokens,
            $scopes,
            'file://' . __DIR__ . '/../Stubs/private.key',
            $encryptionKey
        );
        $server->enableGrantType($grant, new DateInterval('PT1H'));
        $server->enableDPoP(new DPoPProofValidator(new InMemoryDPoPProofRepository(), 'https://as.example.com'));

        $response = $server->respondToAccessTokenRequest(
            (new ServerRequest([], [], self::TOKEN_ENDPOINT, 'POST'))
                ->withHeader('DPoP', $this->key->createProof('POST', self::TOKEN_ENDPOINT))
                ->withParsedBody([
                    'grant_type' => 'refresh_token',
                    'client_id' => 'client',
                    'scope' => 'read',
                    'resource' => 'https://api.example.com/',
                    'refresh_token' => $this->crypt->doEncrypt(json_encode([
                        'client_id' => 'client',
                        'refresh_token_id' => bin2hex(random_bytes(8)),
                        'access_token_id' => 'old-access-token',
                        'user_id' => 'user',
                        'expire_time' => time() + 3600,
                        ...$this->original,
                    ], JSON_THROW_ON_ERROR)),
                ]),
            new Response()
        );

        $body = json_decode((string) $response->getBody(), true);
        self::assertIsArray($body);
        self::assertSame('read', $body['scope']);
        $claims = json_decode((string) base64_decode(strtr(explode('.', $body['access_token'])[1], '-_', '+/'), true), true);
        self::assertSame(['https://api.example.com/'], $claims['resource']);

        if (!isset($body['refresh_token'])) {
            return null;
        }

        $payload = json_decode($this->crypt->doDecrypt($body['refresh_token']), true);
        self::assertIsArray($payload);

        $kept = [];

        foreach ($this->original as $member => $value) {
            $kept[$member] = $payload[$member] ?? null;
        }

        return $kept;
    }

    /**
     * @param ScopeEntityInterface[] $scopes
     */
    private static function createAccessToken(ClientEntityInterface $client, array $scopes): AccessTokenEntityInterface
    {
        $accessToken = new class () extends ResourceRestrictedAccessTokenEntity implements AuthenticationContextAwareInterface, DPoPBoundTokenInterface {
            use AuthenticationContextAwareTrait;
            use DPoPBoundTokenTrait;
        };
        $accessToken->setClient($client);
        $accessToken->setUserIdentifier('user');

        foreach ($scopes as $scope) {
            $accessToken->addScope($scope);
        }

        return $accessToken;
    }
}
