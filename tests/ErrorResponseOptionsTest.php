<?php

declare(strict_types=1);

namespace LeagueTests;

use Closure;
use DateInterval;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\InMemoryAuthCodeRepository;
use LeagueTests\Stubs\PushedAuthorizationRequestRepository;
use LeagueTests\Stubs\UserEntity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

use function is_array;
use function json_decode;
use function parse_str;
use function parse_url;

use const PHP_URL_QUERY;

class ErrorResponseOptionsTest extends TestCase
{
    private const REDIRECT_URI = 'https://client.example/callback';

    /**
     * @return iterable<string, array{Closure(AuthorizationServer, TokenServer, ResourceServer): mixed}>
     */
    public static function provideErrorsWithAHint(): iterable
    {
        $form = static fn (array $body): ServerRequest => (new ServerRequest([], [], null, 'POST'))->withParsedBody($body);
        $query = ['client_id' => 'client', 'response_type' => 'code'];

        yield 'token' => [
            static fn (AuthorizationServer $server) => $server->respondToAccessTokenRequest($form(['grant_type' => 'foo']), new Response()),
        ];
        yield 'token, error of the grant' => [
            static fn (AuthorizationServer $server) => $server->respondToAccessTokenRequest(
                $form(['grant_type' => 'authorization_code', 'client_id' => 'client']),
                new Response()
            ),
        ];
        yield 'authorization' => [
            static fn (AuthorizationServer $server) => $server->validateAuthorizationRequest(new ServerRequest()),
        ];
        yield 'authorization with a redirect' => [
            static fn (AuthorizationServer $server) => $server->validateAuthorizationRequest(
                (new ServerRequest())->withQueryParams($query)
            ),
        ];
        yield 'pushed authorization request' => [
            static fn (AuthorizationServer $server) => $server->respondToPushedAuthorizationRequest($form($query), new Response()),
        ];
        yield 'request URI' => [
            static fn (AuthorizationServer $server) => $server->resolvePushedAuthorizationRequest(
                (new ServerRequest())->withQueryParams(['request_uri' => 'foo', 'client_id' => 'client'])
            ),
        ];
        yield 'device authorization' => [
            static fn (AuthorizationServer $server) => $server->respondToDeviceAuthorizationRequest($form([]), new Response()),
        ];
        yield 'device authorization, second step' => [
            static fn (AuthorizationServer $server) => $server->completeDeviceAuthorizationRequest('foo', 'user', true),
        ];
        yield 'revocation' => [
            static fn (AuthorizationServer $server, TokenServer $tokenServer) => $tokenServer->respondToTokenRevocationRequest($form(['client_id' => 'client']), new Response()),
        ];
        yield 'introspection' => [
            static fn (AuthorizationServer $server, TokenServer $tokenServer) => $tokenServer->respondToTokenIntrospectionRequest($form([]), new Response()),
        ];
        yield 'resource server' => [
            static fn (
                AuthorizationServer $server,
                TokenServer $tokenServer,
                ResourceServer $resourceServer
            ) => $resourceServer->validateAuthenticatedRequest(new ServerRequest()),
        ];
    }

    /**
     * @param Closure(AuthorizationServer, TokenServer, ResourceServer): mixed $operation
     */
    #[DataProvider('provideErrorsWithAHint')]
    public function testHint(Closure $operation): void
    {
        $servers = $this->createServers();
        $exception = self::getError($operation, $servers);
        $hint = $exception->getHint();
        $parameters = self::getParameters($exception->generateHttpResponse(new Response()));

        self::assertNotNull($hint);
        self::assertSame($hint, $parameters['hint'] ?? null);

        foreach ($servers as $server) {
            $server->hideErrorHints();
        }

        $exception = self::getError($operation, $servers);
        unset($parameters['hint']);

        self::assertSame($hint, $exception->getHint());
        self::assertSame($parameters, self::getParameters($exception->generateHttpResponse(new Response())));
    }

    /**
     * @param Closure(AuthorizationServer, TokenServer, ResourceServer): mixed $operation
     */
    #[DataProvider('provideErrorsWithAHint')]
    public function testErrorsAreNotCached(Closure $operation): void
    {
        $response = self::getError($operation, $this->createServers())->generateHttpResponse(
            (new Response())->withHeader('cache-control', 'public')
        );

        self::assertSame(['no-store'], $response->getHeader('Cache-Control'));
        self::assertSame(['no-cache'], $response->getHeader('Pragma'));
    }

    public function testRedirectStatusCode(): void
    {
        foreach ([302, 303] as $statusCode) {
            [$server] = $this->createServers();

            if ($statusCode === 303) {
                $server->useSeeOtherRedirects();
            }

            $client = new ClientEntity();
            $client->setIdentifier('client');
            $client->setRedirectUri(self::REDIRECT_URI);
            $authorizationRequest = new AuthorizationRequest();
            $authorizationRequest->setGrantTypeId('authorization_code');
            $authorizationRequest->setClient($client);
            $authorizationRequest->setUser(new UserEntity());

            // Refused by the grant, and by the user
            $errors = [
                static fn () => $server->validateAuthorizationRequest(
                    (new ServerRequest())->withQueryParams(['client_id' => 'client', 'response_type' => 'code'])
                ),
                static fn () => $server->completeAuthorizationRequest($authorizationRequest, new Response()),
            ];

            foreach ($errors as $operation) {
                $response = self::getError($operation, $this->createServers())->generateHttpResponse(new Response());

                self::assertSame($statusCode, $response->getStatusCode());
                self::assertStringStartsWith(self::REDIRECT_URI . '?', $response->getHeaderLine('Location'));
            }

            $authorizationRequest->setAuthorizationApproved(true);
            $response = $server->completeAuthorizationRequest($authorizationRequest, new Response());

            self::assertSame($statusCode, $response->getStatusCode());
            self::assertStringStartsWith(self::REDIRECT_URI . '?code=', $response->getHeaderLine('Location'));

            // Errors without a redirect keep their status code
            $exception = self::getError(
                static fn () => $server->validateAuthorizationRequest(new ServerRequest()),
                $this->createServers()
            );
            self::assertSame(400, $exception->generateHttpResponse(new Response())->getStatusCode());
        }
    }

    public function testRedirectStatusCodeThatKeepsTheMethodIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        OAuthServerException::accessDenied(null, self::REDIRECT_URI)->withRedirectStatusCode(307);
    }

    /**
     * @return array{AuthorizationServer, TokenServer, ResourceServer}
     */
    private function createServers(): array
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $client->setRedirectUri(self::REDIRECT_URI);
        $clientRepository = self::createStub(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $accessTokenRepository = self::createStub(AccessTokenRepositoryInterface::class);
        $refreshTokenRepository = self::createStub(RefreshTokenRepositoryInterface::class);
        $publicKey = 'file://' . __DIR__ . '/Stubs/public.key';

        $server = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository,
            self::createStub(ScopeRepositoryInterface::class),
            'file://' . __DIR__ . '/Stubs/private.key',
            'password'
        );
        $interval = new DateInterval('PT10M');
        $server->enablePushedAuthorizationRequests(new PushedAuthorizationRequestRepository());
        $server->enableGrantType(new AuthCodeGrant(new InMemoryAuthCodeRepository(), $refreshTokenRepository, $interval));
        $server->enableGrantType(new DeviceCodeGrant(
            self::createStub(DeviceCodeRepositoryInterface::class),
            $refreshTokenRepository,
            $interval,
            'https://as.example/device'
        ));

        return [
            $server,
            new TokenServer($clientRepository, $accessTokenRepository, $refreshTokenRepository, $publicKey, 'password'),
            new ResourceServer($accessTokenRepository, $publicKey),
        ];
    }

    /**
     * @param Closure(AuthorizationServer, TokenServer, ResourceServer): mixed $operation
     * @param array{AuthorizationServer, TokenServer, ResourceServer} $servers
     */
    private static function getError(Closure $operation, array $servers): OAuthServerException
    {
        try {
            $operation(...$servers);
        } catch (OAuthServerException $exception) {
            return $exception;
        }

        self::fail('There was no error');
    }

    /**
     * @return array<array-key, mixed>
     */
    private static function getParameters(ResponseInterface $response): array
    {
        if ($response->hasHeader('Location')) {
            parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $parameters);

            return $parameters;
        }

        $parameters = json_decode((string) $response->getBody(), true);

        return is_array($parameters) ? $parameters : [];
    }
}
