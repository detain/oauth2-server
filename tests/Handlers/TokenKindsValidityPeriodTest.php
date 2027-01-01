<?php

declare(strict_types=1);

namespace LeagueTests\Handlers;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;
use League\OAuth2\Server\Handlers\TokenRevocationHandler;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\TokenExchange\Actor;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DPoPAccessTokenEntity;
use LeagueTests\Stubs\DPoPExchangedAccessTokenEntity;
use LeagueTests\Stubs\ExchangedAccessTokenEntity;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use LeagueTests\Stubs\KeyPair;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function json_decode;

/**
 * Every kind of access token with one validator for both endpoints, which accepts expired tokens.
 */
class TokenKindsValidityPeriodTest extends TestCase
{
    private const THUMBPRINT = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';

    /**
     * @return array<string, array{AccessTokenEntityInterface, KeyPair, array<string, mixed>}>
     */
    public static function tokenKindProvider(): array
    {
        $jwtProfile = new JwtProfileAccessTokenEntity();
        $jwtProfile->setIssuer('https://as.example');
        $jwtProfile->setDefaultAudience('https://api.example');

        $bound = new DPoPAccessTokenEntity();
        $bound->setDPoPKeyThumbprint(self::THUMBPRINT);

        $exchanged = new ExchangedAccessTokenEntity();
        $exchanged->setActor(new Actor(['sub' => 'gateway']));
        $exchanged->setResources(['https://api.example']);

        $boundExchanged = new DPoPExchangedAccessTokenEntity();
        $boundExchanged->setActor(new Actor(['sub' => 'gateway']));
        $boundExchanged->setDPoPKeyThumbprint(self::THUMBPRINT);

        $confirmation = ['token_type' => 'DPoP', 'cnf' => ['jkt' => self::THUMBPRINT]];

        return [
            'default' => [new AccessTokenEntity(), KeyPair::rsa(), ['token_type' => 'Bearer']],
            'RFC 9068' => [clone $jwtProfile, KeyPair::rsa(), ['aud' => ['https://api.example']]],
            'DPoP-bound' => [$bound, KeyPair::rsa(), $confirmation],
            'exchanged' => [$exchanged, KeyPair::rsa(), ['act' => ['sub' => 'gateway'], 'aud' => ['https://api.example']]],
            'exchanged and DPoP-bound' => [$boundExchanged, KeyPair::rsa(), $confirmation + ['act' => ['sub' => 'gateway']]],
            'EC-signed' => [new AccessTokenEntity(), KeyPair::ec('prime256v1'), ['token_type' => 'Bearer']],
            'EC-signed RFC 9068' => [clone $jwtProfile, KeyPair::ec('prime256v1'), ['aud' => ['https://api.example']]],
        ];
    }

    /**
     * @param array<string, mixed> $expectedMembers
     */
    #[DataProvider('tokenKindProvider')]
    public function testValidityPeriod(AccessTokenEntityInterface $entity, KeyPair $keyPair, array $expectedMembers): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('client1');
        $client->setConfidential();

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $clientRepository->method('validateClient')->willReturn(true);

        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->expects(self::once())->method('revokeAccessToken')->with('access1');

        $server = new TokenServer(
            $clientRepository,
            $accessTokenRepository,
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new CryptKey($keyPair->public),
            'a sufficiently long encryption key'
        );

        $validator = new BearerTokenValidator($accessTokenRepository, new DateInterval('P100Y'));
        $introspectionHandler = new TokenIntrospectionHandler();
        $introspectionHandler->setBearerTokenValidator($validator);
        $server->setTokenIntrospectionHandler($introspectionHandler);
        $revocationHandler = new TokenRevocationHandler();
        $revocationHandler->setBearerTokenValidator($validator);
        $server->setTokenRevocationHandler($revocationHandler);

        $entity->setIdentifier('access1');
        $entity->setClient($client);
        $entity->setUserIdentifier('user1');
        $entity->setPrivateKey(new CryptKey($keyPair->private));

        $request = static fn (string $token): ServerRequest => (new ServerRequest())->withParsedBody([
            'client_id' => 'client1',
            'client_secret' => 'secret',
            'token' => $token,
        ]);
        $introspect = static fn (string $token): array => (array) json_decode(
            (string) $server->respondToTokenIntrospectionRequest($request($token), new Response())->getBody(),
            true
        );

        $entity->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $body = $introspect($entity->toString());

        self::assertTrue($body['active']);
        self::assertSame('client1', $body['client_id']);
        self::assertSame('user1', $body['sub']);

        foreach ($expectedMembers as $name => $value) {
            self::assertSame($value, $body[$name] ?? null);
        }

        $entity->setExpiryDateTime(new DateTimeImmutable('-1 second'));
        $expiredToken = $entity->toString();

        self::assertSame(['active' => false], $introspect($expiredToken));

        $server->respondToTokenRevocationRequest($request($expiredToken), new Response());
    }
}
