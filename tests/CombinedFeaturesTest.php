<?php

declare(strict_types=1);

namespace LeagueTests;

use DateInterval;
use Defuse\Crypto\Key;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Metadata\AuthorizationServerMetadata;
use League\OAuth2\Server\Metadata\ProtectedResourceMetadata;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClaimingAuthCodeRepository;
use LeagueTests\Stubs\ClaimingRefreshTokenRepository;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\ResourceRestrictedAccessTokenEntity;
use LeagueTests\Stubs\ResourceRestrictedJwtProfileAccessTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\TestCase;

use function base64_encode;
use function hash;
use function in_array;
use function json_decode;
use function parse_str;
use function parse_url;
use function rtrim;
use function str_repeat;
use function strtr;

use const PHP_URL_FRAGMENT;
use const PHP_URL_QUERY;

/**
 * Uses the features for RFC 7009, 7662, 8414, 8707, 9068, 9207, 9700 and 9728 together.
 */
class CombinedFeaturesTest extends TestCase
{
    private const ISSUER = 'https://as.example.com';
    private const API = 'https://api.example.com/mcp';
    private const OTHER_API = 'https://other.example.com/mcp';
    private const REDIRECT_URI = 'https://client.example.com/cb';

    private Key $encryptionKey;

    private ClaimingAuthCodeRepository $authCodes;

    private ClaimingRefreshTokenRepository $refreshTokens;

    private AccessTokenRepositoryInterface $accessTokens;

    private ClientRepositoryInterface $clients;

    private ScopeRepositoryInterface $scopes;

    private bool $jwtProfile = true;

    /**
     * @var string[]
     */
    public array $revokedAccessTokens = [];

    protected function setUp(): void
    {
        $this->encryptionKey = Key::createNewRandomKey();
        $this->authCodes = new ClaimingAuthCodeRepository();
        $this->refreshTokens = new ClaimingRefreshTokenRepository();

        $client = new ClientEntity();
        $client->setIdentifier('client');
        $client->setRedirectUri(self::REDIRECT_URI);
        $client->setConfidential();

        $this->clients = $this->createMock(ClientRepositoryInterface::class);
        $this->clients->method('getClientEntity')->willReturn($client);
        $this->clients->method('validateClient')->willReturn(true);

        $scope = new ScopeEntity();
        $scope->setIdentifier('read');
        $this->scopes = $this->createMock(ScopeRepositoryInterface::class);
        $this->scopes->method('getScopeEntityByIdentifier')->willReturn($scope);
        $this->scopes->method('finalizeScopes')->willReturnArgument(0);

        $this->accessTokens = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->accessTokens->method('getNewToken')->willReturnCallback($this->createAccessToken(...));
        $this->accessTokens->method('revokeAccessToken')->willReturnCallback(function (string $id): void {
            $this->revokedAccessTokens[] = $id;
        });
        $this->accessTokens->method('isAccessTokenRevoked')->willReturnCallback(
            fn (string $id): bool => in_array($id, $this->revokedAccessTokens, true)
        );
    }

    public function testFullFlow(): void
    {
        $server = $this->createServer();
        $code = $this->authorize($server);
        $tokens = $this->requestToken($server, $this->codeExchange($code) + ['resource' => self::API]);

        // Only the requested resource server accepts the token
        $request = (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $tokens['access_token']);
        $validated = $this->createResourceServer(self::API)->validateAuthenticatedRequest($request);
        self::assertSame('client', $validated->getAttribute('oauth_client_id'));
        self::assertSame(['read'], $validated->getAttribute('oauth_scopes'));
        self::assertSame([self::API], $validated->getAttribute('oauth_audience'));

        $exception = $this->catchException(
            fn () => $this->createResourceServer(self::OTHER_API)->validateAuthenticatedRequest($request)
        );
        self::assertSame('invalid_token', $exception->getErrorType());
        self::assertStringContainsString(
            'resource_metadata="https://other.example.com/.well-known/oauth-protected-resource/mcp"',
            $exception->getHttpHeaders()['WWW-Authenticate']
        );

        // The refresh token still covers both resources
        $refreshed = $this->requestToken($server, [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $tokens['refresh_token'],
            'resource'      => self::OTHER_API,
        ]);
        $request = (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $refreshed['access_token']);
        $validated = $this->createResourceServer(self::OTHER_API)->validateAuthenticatedRequest($request);
        self::assertSame([self::OTHER_API], $validated->getAttribute('oauth_audience'));
    }

    public function testEncryptionKeyCanBeChanged(): void
    {
        $server = $this->createServer();
        $code = $this->authorize($server);
        $refreshToken = $this->requestToken($server, $this->codeExchange($this->authorize($server)))['refresh_token'];

        $oldKey = $this->encryptionKey;
        $this->encryptionKey = Key::createNewRandomKey();
        $refresh = ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken];
        $introspect = fn (TokenServer $tokenServer, string $token): mixed => json_decode(
            (string) $tokenServer->respondToTokenIntrospectionRequest($this->tokenRequest(['token' => $token]), new Response())->getBody(),
            true
        )['active'] ?? null;

        // Without the old key everything is invalid
        $server = $this->createServer();
        $tokenServer = $this->createTokenServer($this->clients);
        self::assertSame(
            'invalid_grant',
            $this->catchException(fn () => $this->requestToken($server, $this->codeExchange($code)))->getErrorType()
        );
        self::assertSame(
            'invalid_grant',
            $this->catchException(fn () => $this->requestToken($server, $refresh))->getErrorType()
        );
        self::assertFalse($introspect($tokenServer, $refreshToken));

        $server->setPreviousEncryptionKeys([$oldKey]);
        $tokenServer->setPreviousEncryptionKeys([$oldKey]);
        // A grant that is enabled later gets the keys too
        $server->enableGrantType(new RefreshTokenGrant($this->refreshTokens));

        self::assertTrue($introspect($tokenServer, $refreshToken));
        $this->requestToken($server, $this->codeExchange($code));
        $newRefreshToken = $this->requestToken($server, $refresh)['refresh_token'];

        // The new refresh token does not need the old key
        self::assertTrue($introspect($this->createTokenServer($this->clients), $newRefreshToken));
    }

    public function testEmptyEncryptionKeysAreRefused(): void
    {
        foreach ([$this->createServer(), $this->createTokenServer($this->clients)] as $server) {
            try {
                $server->setPreviousEncryptionKeys(['']);
                self::fail('An empty key was accepted');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('An encryption key cannot be empty', $exception->getMessage());
            }
        }
    }

    public function testRejectedResourceDoesNotUseUpCodeOrRefreshToken(): void
    {
        $server = $this->createServer();
        $exchange = $this->codeExchange($this->authorize($server));
        $unknown = ['resource' => 'https://unknown.example.com/'];

        $exception = $this->catchException(fn () => $this->requestToken($server, $exchange + $unknown));
        self::assertSame('invalid_target', $exception->getErrorType());
        self::assertClaims(0, $this->authCodes);

        $tokens = $this->requestToken($server, $exchange);
        self::assertClaims(1, $this->authCodes);

        $refresh = ['grant_type' => 'refresh_token', 'refresh_token' => $tokens['refresh_token']];
        $exception = $this->catchException(fn () => $this->requestToken($server, $refresh + $unknown));
        self::assertSame('invalid_target', $exception->getErrorType());
        self::assertClaims(0, $this->refreshTokens);

        self::assertArrayHasKey('access_token', $this->requestToken($server, $refresh));
        self::assertClaims(1, $this->refreshTokens);
    }

    private static function assertClaims(int $expected, ClaimingAuthCodeRepository|ClaimingRefreshTokenRepository $repository): void
    {
        self::assertCount($expected, $repository->claims);
    }

    public function testRepeatedScopeIsLookedUpOnce(): void
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier('read');
        $scopes = $this->createMock(ScopeRepositoryInterface::class);
        $scopes->expects(self::once())->method('getScopeEntityByIdentifier')->willReturn($scope);
        $this->scopes = $scopes;

        $authRequest = $this->createServer()->validateAuthorizationRequest((new ServerRequest())->withQueryParams([
            'response_type'         => 'code',
            'client_id'             => 'client',
            'scope'                 => str_repeat('read ', 1000),
            'code_challenge'        => str_repeat('a', 43),
            'code_challenge_method' => 'S256',
        ]));

        self::assertSame([$scope], $authRequest->getScopes());
    }

    public function testUnsupportedEntityDoesNotUseUpTheCode(): void
    {
        $code = $this->authorize($this->createServer());

        // The application is rolled back to an entity without support for resources
        $accessTokens = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokens->method('getNewToken')->willReturn(new AccessTokenEntity());
        $this->accessTokens = $accessTokens;

        try {
            $this->requestToken($this->createServer(), $this->codeExchange($code));
            self::fail('The resources were ignored');
        } catch (LogicException) {
            self::assertClaims(0, $this->authCodes);
        }
    }

    public function testBearerTokenValidatorRejectsJwtProfileTokens(): void
    {
        $server = $this->createServer();
        $tokens = $this->requestToken($server, $this->codeExchange($this->authorize($server)));

        $validator = new BearerTokenValidator($this->accessTokens);
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/Stubs/public.key'));

        $exception = $this->catchException(fn () => $validator->validateAuthorization(
            (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $tokens['access_token'])
        ));

        self::assertSame('Access token must be validated with JwtProfileTokenValidator', $exception->getHint());

        // Nor does it skip the audience of such a token when it acts for a resource server
        $validator->setResourceIdentifiers([self::API]);
        $exception = $this->catchException(
            fn () => $validator->validateBearerToken(new ServerRequest(), $tokens['access_token'])
        );
        self::assertSame('Access token must be validated with JwtProfileTokenValidator', $exception->getHint());
    }

    public function testValidateBearerTokenChecksTheResource(): void
    {
        $this->jwtProfile = false;
        $server = $this->createServer();
        $tokens = $this->requestToken(
            $server,
            $this->codeExchange($this->authorize($server)) + ['resource' => self::API]
        );

        $validator = new BearerTokenValidator($this->accessTokens);
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/Stubs/public.key'));

        $validator->setResourceIdentifiers([self::API]);
        self::assertSame(
            [self::API],
            $validator->validateBearerToken(new ServerRequest(), $tokens['access_token'])['resource']
        );

        $validator->setResourceIdentifiers([self::OTHER_API]);
        $exception = $this->catchException(
            fn () => $validator->validateBearerToken(new ServerRequest(), $tokens['access_token'])
        );
        self::assertSame('Access token is not intended for this resource server', $exception->getHint());
    }

    public function testResourceServerMayIntrospectTokensForIt(): void
    {
        foreach ([true, false] as $this->jwtProfile) {
            $server = $this->createServer();
            $tokens = $this->requestToken(
                $server,
                $this->codeExchange($this->authorize($server)) + ['resource' => self::API]
            );

            foreach ([self::API => true, self::OTHER_API => false] as $resourceServer => $active) {
                $client = new ClientEntity();
                $client->setIdentifier($resourceServer);
                $client->setConfidential();
                $clients = $this->createMock(ClientRepositoryInterface::class);
                $clients->method('getClientEntity')->willReturn($client);
                $clients->method('validateClient')->willReturn(true);

                $response = $this->createTokenServer($clients)->respondToTokenIntrospectionRequest(
                    $this->tokenRequest(['token' => $tokens['access_token'], 'client_id' => $resourceServer]),
                    new Response()
                );

                self::assertSame($active, json_decode((string) $response->getBody(), true)['active']);
            }
        }
    }

    public function testImplicitGrantErrorStaysInTheFragment(): void
    {
        $server = $this->createServer();
        $grant = new ImplicitGrant(new DateInterval('PT1H'));
        $grant->setIssuer(self::ISSUER);
        $server->enableGrantType($grant);

        $authRequest = $server->validateAuthorizationRequest((new ServerRequest())->withQueryParams([
            'response_type' => 'token',
            'client_id'     => 'client',
            'redirect_uri'  => self::REDIRECT_URI,
        ]));
        $authRequest->setUser(new UserEntity());

        $location = $this->catchException(
            fn () => $server->completeAuthorizationRequest($authRequest, new Response())
        )->generateHttpResponse(new Response())->getHeaderLine('Location');

        parse_str((string) parse_url($location, PHP_URL_FRAGMENT), $parameters);
        self::assertSame(self::ISSUER, $parameters['iss'] ?? null);
        self::assertSame('access_denied', $parameters['error'] ?? null);
    }

    public function testIntrospectAndRevokeJwtProfileTokens(): void
    {
        $this->assertIntrospectionAndRevocation();
    }

    public function testIntrospectAndRevokeDefaultTokens(): void
    {
        $this->jwtProfile = false;
        $this->assertIntrospectionAndRevocation();
    }

    public function testMetadataFollowsTheGrants(): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer($this->createServer(), self::ISSUER)
            ->setAuthorizationEndpoint(self::ISSUER . '/authorize')
            ->setTokenEndpoint(self::ISSUER . '/token')
            ->toArray();

        self::assertTrue($metadata['authorization_response_iss_parameter_supported']);
        self::assertSame(['S256'], $metadata['code_challenge_methods_supported']);
    }

    public function testMetadataDoesNotPromiseAnIssuerThatSomeGrantOmits(): void
    {
        $server = $this->createServer();
        $server->enableGrantType(new ImplicitGrant(new DateInterval('PT1H')));

        $metadata = AuthorizationServerMetadata::fromAuthorizationServer($server, self::ISSUER)
            ->setAuthorizationEndpoint(self::ISSUER . '/authorize')
            ->setTokenEndpoint(self::ISSUER . '/token')
            ->toArray();

        self::assertArrayNotHasKey('authorization_response_iss_parameter_supported', $metadata);
    }

    public function testMetadataRejectsAnotherIssuerThanTheGrants(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('A grant sends an issuer');

        AuthorizationServerMetadata::fromAuthorizationServer($this->createServer(), self::ISSUER . '/');
    }

    public function testLongScopeIsNotSplit(): void
    {
        $exception = $this->catchException(
            fn () => (new ClientCredentialsGrant())->validateScopes(str_repeat(' ', 65537))
        );

        self::assertSame('invalid_request', $exception->getErrorType());
        self::assertSame('The `scope` parameter is too long', $exception->getHint());
    }

    public function testLargeTokenIsNotDecoded(): void
    {
        $tokenServer = $this->createTokenServer($this->clients);
        $request = $this->tokenRequest(['token' => str_repeat('a', 262145)]);

        // Not the response for an unknown token: nobody knows if this one is valid
        foreach ([$tokenServer->respondToTokenIntrospectionRequest(...), $tokenServer->respondToTokenRevocationRequest(...)] as $respond) {
            $exception = $this->catchException(static fn () => $respond($request, new Response()));

            self::assertSame('invalid_request', $exception->getErrorType());
            self::assertSame(413, $exception->getHttpStatusCode());
        }
    }

    private function assertIntrospectionAndRevocation(): void
    {
        $server = $this->createServer();
        $tokens = $this->requestToken(
            $server,
            $this->codeExchange($this->authorize($server)) + ['resource' => self::API]
        );

        $tokenServer = $this->createTokenServer($this->clients);
        $request = $this->tokenRequest(['token' => $tokens['access_token']]);

        $introspect = static fn (): array => (array) json_decode(
            (string) $tokenServer->respondToTokenIntrospectionRequest($request, new Response())->getBody(),
            true
        );

        $response = $introspect();
        self::assertTrue($response['active']);
        self::assertSame('client', $response['client_id']);
        self::assertSame('read', $response['scope']);
        // A resource server can tell that the token is not meant for another one
        self::assertSame([self::API], $response['aud']);

        $tokenServer->respondToTokenRevocationRequest($request, new Response());

        self::assertSame([$response['jti']], $this->revokedAccessTokens);
        self::assertSame(['active' => false], $introspect());
    }

    private function createTokenServer(ClientRepositoryInterface $clients): TokenServer
    {
        return new TokenServer(
            $clients,
            $this->accessTokens,
            $this->refreshTokens,
            'file://' . __DIR__ . '/Stubs/public.key',
            $this->encryptionKey
        );
    }

    private function createServer(): AuthorizationServer
    {
        $server = new AuthorizationServer(
            $this->clients,
            $this->accessTokens,
            $this->scopes,
            'file://' . __DIR__ . '/Stubs/private.key',
            $this->encryptionKey
        );

        $grant = new AuthCodeGrant($this->authCodes, $this->refreshTokens, new DateInterval('PT10M'));
        $grant->setIssuer(self::ISSUER);
        $grant->requireCodeChallengeForAllClients();
        $grant->disablePlainCodeChallengeMethod();
        $server->enableGrantType($grant);
        $server->enableGrantType(new RefreshTokenGrant($this->refreshTokens));

        return $server;
    }

    private function createResourceServer(string $resource): ResourceServer
    {
        $publicKey = 'file://' . __DIR__ . '/Stubs/public.key';
        $server = new ResourceServer(
            $this->accessTokens,
            $publicKey,
            new JwtProfileTokenValidator($this->accessTokens, $publicKey, self::ISSUER, $resource)
        );
        $server->setBearerChallenge(
            new BearerChallenge(resourceMetadataUrl: ProtectedResourceMetadata::getWellKnownUrl($resource))
        );

        return $server;
    }

    private function createAccessToken(ClientEntityInterface $client): AccessTokenEntityInterface
    {
        if ($this->jwtProfile) {
            $accessToken = new ResourceRestrictedJwtProfileAccessTokenEntity();
            $accessToken->setIssuer(self::ISSUER);
            $accessToken->setDefaultAudience('https://default.example.com/');
        } else {
            $accessToken = new ResourceRestrictedAccessTokenEntity();
        }

        $accessToken->setClient($client);
        $accessToken->setUserIdentifier('user');
        $scope = new ScopeEntity();
        $scope->setIdentifier('read');
        $accessToken->addScope($scope);

        return $accessToken;
    }

    private function authorize(AuthorizationServer $server): string
    {
        $challenge = rtrim(strtr(base64_encode(hash('sha256', self::codeVerifier(), true)), '+/', '-_'), '=');
        $authRequest = $server->validateAuthorizationRequest((new ServerRequest())->withQueryParams([
            'response_type'         => 'code',
            'client_id'             => 'client',
            'redirect_uri'          => self::REDIRECT_URI,
            'scope'                 => 'read',
            'code_challenge'        => $challenge,
            'code_challenge_method' => 'S256',
            'resource'              => [self::API, self::OTHER_API],
        ]));
        $authRequest->setUser(new UserEntity());
        $authRequest->setAuthorizationApproved(true);

        $location = $server->completeAuthorizationRequest($authRequest, new Response())->getHeaderLine('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        self::assertSame(self::ISSUER, $query['iss'] ?? null);
        self::assertIsString($query['code'] ?? null);

        return $query['code'];
    }

    private static function codeVerifier(): string
    {
        return str_repeat('verifier', 8);
    }

    /**
     * @return array<string, string>
     */
    private function codeExchange(string $code): array
    {
        return [
            'grant_type'    => 'authorization_code',
            'redirect_uri'  => self::REDIRECT_URI,
            'code'          => $code,
            'code_verifier' => self::codeVerifier(),
        ];
    }

    /**
     * @param array<string, string> $body
     */
    private function tokenRequest(array $body): ServerRequest
    {
        return (new ServerRequest())->withParsedBody($body + ['client_id' => 'client', 'client_secret' => 'secret']);
    }

    /**
     * @param array<string, string> $body
     *
     * @return array<string, non-empty-string>
     */
    private function requestToken(AuthorizationServer $server, array $body): array
    {
        $response = $server->respondToAccessTokenRequest($this->tokenRequest($body), new Response());

        return (array) json_decode((string) $response->getBody(), true);
    }

    private function catchException(callable $callback): OAuthServerException
    {
        try {
            $callback();
        } catch (OAuthServerException $exception) {
            return $exception;
        }

        self::fail('The request was accepted');
    }
}
