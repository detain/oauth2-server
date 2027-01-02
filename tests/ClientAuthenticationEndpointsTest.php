<?php

declare(strict_types=1);

namespace LeagueTests;

use Closure;
use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AbstractHandler;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;
use League\OAuth2\Server\Handlers\TokenRevocationHandler;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\TokenExchange\TokenExchangePolicyInterface;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\StubResponseType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function base64_encode;

/**
 * Every endpoint that authenticates clients has to do it in the same way.
 */
class ClientAuthenticationEndpointsTest extends TestCase
{
    /**
     * @return iterable<string, array{?string, array<string, string>, string, int}>
     */
    public static function refusedProvider(): iterable
    {
        $basic = 'Basic ' . base64_encode('confidential:secret');

        yield 'no secret' => [null, ['client_id' => 'confidential'], 'invalid_client', 1];
        yield 'wrong secret' => [null, ['client_id' => 'confidential', 'client_secret' => 'wrong'], 'invalid_client', 1];
        yield 'empty Basic password' => ['Basic ' . base64_encode('confidential:'), ['client_id' => 'confidential'], 'invalid_client', 1];
        yield 'unusable Basic header' => ['Basic ||', ['client_id' => 'confidential', 'client_secret' => 'secret'], 'invalid_client', 1];
        yield 'two methods' => [$basic, ['client_id' => 'confidential', 'client_secret' => 'secret'], 'invalid_request', 0];
        yield 'two clients' => [$basic, ['client_id' => 'other'], 'invalid_request', 0];
    }

    /**
     * @param array<string, string> $body
     */
    #[DataProvider('refusedProvider')]
    public function testRefused(?string $header, array $body, string $errorType, int $expectedEvents): void
    {
        $request = (new ServerRequest([], [], null, 'POST'))->withParsedBody($body);

        if ($header !== null) {
            $request = $request->withHeader('Authorization', $header);
        }

        foreach ($this->getEndpoints() as $name => [$handler, $respond]) {
            self::assertSame([$errorType, $expectedEvents], $this->call($handler, $respond, $request), $name);
        }
    }

    public function testPublicClientCannotIntrospect(): void
    {
        $request = (new ServerRequest([], [], null, 'POST'))->withParsedBody(['client_id' => 'public', 'token' => 'x']);
        [$handler, $respond] = $this->getEndpoints()['introspection'];

        self::assertSame(['invalid_client', 1], $this->call($handler, $respond, $request));
    }

    /**
     * Only the client itself may learn that it exists but must not use the grant.
     */
    public function testGrantPermissionIsCheckedAfterTheAuthentication(): void
    {
        $request = (new ServerRequest([], [], null, 'POST'));
        $endpoints = $this->getEndpoints();

        foreach (['token exchange', 'pushed authorization request', 'device authorization'] as $name) {
            [$handler, $respond] = $endpoints[$name];

            foreach (['without-grants' => 1, 'unknown' => 1] as $clientId => $expectedEvents) {
                foreach ([[], ['client_secret' => 'wrong']] as $credentials) {
                    self::assertSame(
                        ['invalid_client', $expectedEvents],
                        $this->call($handler, $respond, $request->withParsedBody(['client_id' => $clientId] + $credentials)),
                        $name
                    );
                }
            }

            self::assertSame(
                ['unauthorized_client', 0],
                $this->call(
                    $handler,
                    $respond,
                    $request->withParsedBody(['client_id' => 'without-grants', 'client_secret' => 'secret'])
                ),
                $name
            );
        }
    }

    /**
     * @return array<string, array{AbstractHandler, Closure(ServerRequestInterface): mixed}>
     */
    private function getEndpoints(): array
    {
        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $interval = new DateInterval('PT10M');

        $introspection = new TokenIntrospectionHandler();
        $revocation = new TokenRevocationHandler();
        $exchange = new TokenExchangeGrant($this->createMock(TokenExchangePolicyInterface::class));
        $authCode = new AuthCodeGrant($this->createMock(AuthCodeRepositoryInterface::class), $refreshTokenRepository, $interval);
        $device = new DeviceCodeGrant($this->createMock(DeviceCodeRepositoryInterface::class), $refreshTokenRepository, $interval, 'https://as.example/device');

        return [
            'introspection' => [$introspection, static fn (ServerRequestInterface $request) => $introspection->respondToRequest($request, new Response())],
            'revocation' => [$revocation, static fn (ServerRequestInterface $request) => $revocation->respondToRequest($request, new Response())],
            'token exchange' => [$exchange, static fn (ServerRequestInterface $request) => $exchange->respondToAccessTokenRequest($request, new StubResponseType(), $interval)],
            'pushed authorization request' => [$authCode, $authCode->authenticatePushedAuthorizationRequestClient(...)],
            'device authorization' => [$device, $device->respondToDeviceAuthorizationRequest(...)],
        ];
    }

    /**
     * @param Closure(ServerRequestInterface): mixed $respond
     *
     * @return array{?string, int} Error type and number of failure events
     */
    private function call(AbstractHandler $handler, Closure $respond, ServerRequestInterface $request): array
    {
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturnCallback(static function (string $identifier): ?ClientEntity {
            if ($identifier === 'unknown') {
                return null;
            }

            $client = $identifier !== 'without-grants' ? new ClientEntity() : new class () extends ClientEntity {
                public function supportsGrantType(string $grantType): bool
                {
                    return false;
                }
            };
            $client->setIdentifier($identifier === '' ? 'empty' : $identifier);

            if ($identifier !== 'public') {
                $client->setConfidential();
            }

            return $client;
        });
        $clientRepository->method('validateClient')->willReturnCallback(
            static fn (string $identifier, ?string $secret): bool => $secret === 'secret'
        );
        $handler->setClientRepository($clientRepository);

        $events = 0;
        $handler->getEmitter()->subscribeTo(RequestEvent::CLIENT_AUTHENTICATION_FAILED, static function () use (&$events): void {
            ++$events;
        });

        try {
            $respond($request);
        } catch (OAuthServerException $e) {
            return [$e->getErrorType(), $events];
        }

        return [null, $events];
    }
}
