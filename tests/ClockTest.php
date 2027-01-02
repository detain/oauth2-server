<?php

declare(strict_types=1);

namespace LeagueTests;

use Closure;
use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenType;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\FixedClock;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use LeagueTests\Stubs\PushedAuthorizationRequestRepository;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\TokenExchangePolicy;
use LeagueTests\Stubs\UserEntity;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function array_key_first;
use function json_decode;

/**
 * All parts of a server tell the time with the PSR-20 clock that was injected.
 */
class ClockTest extends TestCase
{
    /**
     * Far enough from the system time that nothing works if that is used somewhere
     */
    private const NOW = 4070908800;

    private const ISSUER = 'https://as.example.com';

    private const API = 'https://api.example.com/';

    private const REDIRECT_URI = 'https://client.example.com/cb';

    private ClientRepositoryInterface $clients;

    private AccessTokenRepositoryInterface $accessTokens;

    private RefreshTokenRepositoryInterface $refreshTokens;

    private bool $jwtProfile = false;

    protected function setUp(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $client->setRedirectUri(self::REDIRECT_URI);
        $client->setConfidential();

        $this->clients = $this->createMock(ClientRepositoryInterface::class);
        $this->clients->method('getClientEntity')->willReturn($client);
        $this->clients->method('validateClient')->willReturn(true);

        $this->accessTokens = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->accessTokens->method('getNewToken')->willReturnCallback(function () use ($client): AccessTokenEntityInterface {
            $accessToken = new AccessTokenEntity();

            if ($this->jwtProfile) {
                $accessToken = new JwtProfileAccessTokenEntity();
                $accessToken->setIssuer(self::ISSUER);
                $accessToken->setDefaultAudience(self::API);
            }

            $accessToken->setClient($client);
            $accessToken->setUserIdentifier('user');

            return $accessToken;
        });

        $this->refreshTokens = $this->createMock(RefreshTokenRepositoryInterface::class);
        $this->refreshTokens->method('getNewRefreshToken')->willReturnCallback(static fn () => new RefreshTokenEntity());
    }

    #[TestWith([true])]
    #[TestWith([false])]
    public function testClockOfTheAuthorizationServer(bool $setFirst): void
    {
        $server = $this->createServer();

        if ($setFirst) {
            $server->setClock(new FixedClock(self::NOW));
        }

        $repository = new PushedAuthorizationRequestRepository();
        $server->enablePushedAuthorizationRequests($repository);
        $server->enableGrantType(new ClientCredentialsGrant(), new DateInterval('PT20M'));
        $server->enableGrantType($this->createDeviceCodeGrant());

        if (!$setFirst) {
            $server->setClock(new FixedClock(self::NOW));
        }

        $response = self::decode($server->respondToAccessTokenRequest(self::createRequest([
            'grant_type' => 'client_credentials',
        ]), new Response()));
        self::assertSame(1200, $response['expires_in']);

        $response = self::decode($server->respondToDeviceAuthorizationRequest(self::createRequest([]), new Response()));
        self::assertSame(600, $response['expires_in']);

        $this->pushAuthorizationRequest($server);
        $reference = array_key_first($repository->payloads);
        self::assertNotNull($reference);
        self::assertSame(
            self::NOW + 300,
            ((array) json_decode($repository->payloads[$reference], true))['expires_at'] ?? null
        );
    }

    public function testClockOfAGrant(): void
    {
        $server = $this->createServer();
        $clientCredentials = new ClientCredentialsGrant();
        $clientCredentials->setClock(new FixedClock(self::NOW));
        $deviceCode = $this->createDeviceCodeGrant();
        $deviceCode->setClock(new FixedClock(self::NOW));
        $server->enableGrantType($clientCredentials);
        $server->enableGrantType($deviceCode);

        $response = self::decode($server->respondToAccessTokenRequest(self::createRequest([
            'grant_type' => 'client_credentials',
        ]), new Response()));
        self::assertSame(3600, $response['expires_in']);

        $response = self::decode($server->respondToDeviceAuthorizationRequest(self::createRequest([]), new Response()));
        self::assertSame(600, $response['expires_in']);
    }

    public function testPushedAuthorizationRequest(): void
    {
        $server = $this->createServer();
        $server->enablePushedAuthorizationRequests(new PushedAuthorizationRequestRepository());
        $server->setClock(new FixedClock(self::NOW));
        $request = (new ServerRequest())->withQueryParams([
            'client_id' => 'client',
            'request_uri' => $this->pushAuthorizationRequest($server),
        ]);

        $server->setClock(new FixedClock(self::NOW + 299));
        $authRequest = $server->validateAuthorizationRequest($request);
        self::assertSame('client', $authRequest->getClient()->getIdentifier());

        $server->setClock(new FixedClock(self::NOW + 300));
        $this->assertRefused(static fn () => $server->validateAuthorizationRequest($request));

        // It can be completed within another hour
        $authRequest->setUser(new UserEntity());
        $server->setClock(new FixedClock(self::NOW + 300 + 3600));
        $this->assertRefused(static fn () => $server->completeAuthorizationRequest($authRequest, new Response()));
        $server->setClock(new FixedClock(self::NOW + 300 + 3599));
        $exception = $this->assertRefused(
            static fn () => $server->completeAuthorizationRequest($authRequest, new Response())
        );
        self::assertSame('access_denied', $exception->getErrorType());
    }

    public function testIntrospection(): void
    {
        $tokens = $this->issueTokens();
        $server = new TokenServer(
            $this->clients,
            $this->accessTokens,
            $this->refreshTokens,
            'file://' . __DIR__ . '/Stubs/public.key',
            'encryption key'
        );
        $isActive = static function (string $type, int $time) use ($server, $tokens): mixed {
            $server->setClock(new FixedClock($time));
            $request = self::createRequest(['token' => $tokens[$type]]);

            return self::decode($server->respondToTokenIntrospectionRequest($request, new Response()))['active'];
        };

        self::assertTrue($isActive('access_token', self::NOW + 3599));
        self::assertFalse($isActive('access_token', self::NOW + 3600));
        self::assertTrue($isActive('refresh_token', self::NOW + 7200));
        self::assertFalse($isActive('refresh_token', self::NOW + 7201));
    }

    #[TestWith([true])]
    #[TestWith([false])]
    public function testResourceServer(bool $jwtProfile): void
    {
        $this->jwtProfile = $jwtProfile;
        $request = (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $this->issueTokens()['access_token']);
        $publicKey = 'file://' . __DIR__ . '/Stubs/public.key';
        $server = new ResourceServer(
            $this->accessTokens,
            $publicKey,
            $jwtProfile
                ? new JwtProfileTokenValidator($this->accessTokens, $publicKey, self::ISSUER, self::API)
                : null
        );

        $server->setClock(new FixedClock(self::NOW + 3599));
        self::assertSame('client', $server->validateAuthenticatedRequest($request)->getAttribute('oauth_client_id'));

        $server->setClock(new FixedClock(self::NOW + 3600));
        $this->assertRefused(static fn () => $server->validateAuthenticatedRequest($request));
    }

    public function testClockOfAValidatorCanBeChangedAfterTheKeyWasSet(): void
    {
        $token = $this->issueTokens()['access_token'];
        $validator = new BearerTokenValidator($this->accessTokens);
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/Stubs/public.key'));

        self::assertSame('user', $validator->validateBearerToken(new ServerRequest(), $token)['sub']);

        $validator->setClock(new FixedClock(self::NOW + 3600));
        $this->assertRefused(static fn () => $validator->validateBearerToken(new ServerRequest(), $token));
    }

    public function testRequiredAuthentication(): void
    {
        $server = new ResourceServer($this->accessTokens, 'file://' . __DIR__ . '/Stubs/public.key');
        $request = (new ServerRequest())->withAttribute('oauth_auth_time', self::NOW);

        $server->setClock(new FixedClock(self::NOW + 60));
        $server->requireAuthentication($request, maxAge: 60);

        $server->setClock(new FixedClock(self::NOW + 61));
        $exception = $this->assertRefused(static fn () => $server->requireAuthentication($request, maxAge: 60));
        self::assertSame('insufficient_user_authentication', $exception->getErrorType());
    }

    public function testTokenExchange(): void
    {
        $subjectToken = $this->issueTokens()['access_token'];
        $grant = new TokenExchangeGrant(new TokenExchangePolicy(static fn () => TokenExchangeApproval::impersonation()));
        $grant->enableSubjectTokenType(
            TokenType::ACCESS_TOKEN,
            new IssuedAccessTokenValidator($this->accessTokens, 'file://' . __DIR__ . '/Stubs/public.key')
        );
        $server = $this->createServer();
        $server->enableGrantType($grant);
        $request = self::createRequest([
            'grant_type' => $grant->getIdentifier(),
            'subject_token' => $subjectToken,
            'subject_token_type' => TokenType::ACCESS_TOKEN,
        ]);

        $server->setClock(new FixedClock(self::NOW + 3000));
        $response = self::decode($server->respondToAccessTokenRequest($request, new Response()));
        self::assertSame(600, $response['expires_in']);

        $server->setClock(new FixedClock(self::NOW + 3600));
        $this->assertRefused(static fn () => $server->respondToAccessTokenRequest($request, new Response()));
    }

    /**
     * @return array<string, non-empty-string> An access token that is valid for an hour and a refresh token for two
     */
    private function issueTokens(): array
    {
        $users = $this->createMock(UserRepositoryInterface::class);
        $users->method('getUserEntityByUserCredentials')->willReturn(new UserEntity());
        $grant = new PasswordGrant($users, $this->refreshTokens);
        $grant->setRefreshTokenTTL(new DateInterval('PT2H'));
        $server = $this->createServer();
        $server->setClock(new FixedClock(self::NOW));
        $server->enableGrantType($grant);

        return self::decode($server->respondToAccessTokenRequest(self::createRequest([
            'grant_type' => 'password',
            'username' => 'user',
            'password' => 'password',
        ]), new Response()));
    }

    private function createServer(): AuthorizationServer
    {
        $scopes = $this->createMock(ScopeRepositoryInterface::class);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        return new AuthorizationServer(
            $this->clients,
            $this->accessTokens,
            $scopes,
            'file://' . __DIR__ . '/Stubs/private.key',
            'encryption key'
        );
    }

    private function createDeviceCodeGrant(): DeviceCodeGrant
    {
        $deviceCodes = $this->createMock(DeviceCodeRepositoryInterface::class);
        $deviceCodes->method('getNewDeviceCode')->willReturnCallback(static fn () => new DeviceCodeEntity());

        return new DeviceCodeGrant(
            $deviceCodes,
            $this->refreshTokens,
            new DateInterval('PT10M'),
            'https://as.example.com/device'
        );
    }

    private function pushAuthorizationRequest(AuthorizationServer $server): string
    {
        $server->enableGrantType(new AuthCodeGrant(
            $this->createMock(AuthCodeRepositoryInterface::class),
            $this->refreshTokens,
            new DateInterval('PT10M')
        ));

        return self::decode($server->respondToPushedAuthorizationRequest(self::createRequest([
            'response_type' => 'code',
            'redirect_uri' => self::REDIRECT_URI,
        ]), new Response()))['request_uri'];
    }

    /**
     * @param array<string, string> $parameters
     */
    private static function createRequest(array $parameters): ServerRequestInterface
    {
        return (new ServerRequest())
            ->withMethod('POST')
            ->withParsedBody($parameters + ['client_id' => 'client', 'client_secret' => 'secret']);
    }

    /**
     * @return array<string, mixed>
     */
    private static function decode(ResponseInterface $response): array
    {
        return (array) json_decode((string) $response->getBody(), true);
    }

    private function assertRefused(Closure $callback): OAuthServerException
    {
        try {
            $callback();
        } catch (OAuthServerException $exception) {
            return $exception;
        }

        self::fail('The request was accepted');
    }
}
