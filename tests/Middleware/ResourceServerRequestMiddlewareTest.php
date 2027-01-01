<?php

declare(strict_types=1);

namespace LeagueTests\Middleware;

use Closure;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ResponseFactory;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Middleware\ResourceServerRequestMiddleware;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\ScopeEntity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RuntimeException;
use Throwable;

use function json_decode;
use function substr;

class ResourceServerRequestMiddlewareTest extends TestCase
{
    public function testHandlerGetsTheValidatedRequest(): void
    {
        $handlerResponse = new Response('php://memory', 204);
        $handledRequest = null;

        $responseFactory = $this->createMock(ResponseFactoryInterface::class);
        $responseFactory->expects(self::never())->method('createResponse');

        $response = (new ResourceServerRequestMiddleware($this->createServer(), $responseFactory))->process(
            $this->createRequest('Bearer ' . self::createToken('+1 hour'))->withAttribute('route', 'photos'),
            $this->createHandler(
                static function (ServerRequestInterface $request) use (&$handledRequest, $handlerResponse): ResponseInterface {
                    $handledRequest = $request;

                    return $handlerResponse;
                }
            )
        );

        self::assertSame($handlerResponse, $response);
        self::assertInstanceOf(ServerRequestInterface::class, $handledRequest);
        self::assertSame('test', $handledRequest->getAttribute('oauth_access_token_id'));
        self::assertSame('clientName', $handledRequest->getAttribute('oauth_client_id'));
        self::assertSame('123', $handledRequest->getAttribute('oauth_user_id'));
        self::assertSame(['photos:read'], $handledRequest->getAttribute('oauth_scopes'));
        self::assertSame('photos', $handledRequest->getAttribute('route'));
    }

    /**
     * @return array<string, array{string|null}>
     */
    public static function invalidAuthorizationProvider(): array
    {
        return [
            'no header'         => [null],
            'empty header'      => [''],
            'no token'          => ['Bearer '],
            'malformed token'   => ['Bearer not-a-jwt'],
            'other scheme'      => ['Basic Zm9vOmJhcg=='],
            'expired token'     => ['Bearer ' . self::createToken('-1 hour')],
            'broken signature'  => ['Bearer ' . substr(self::createToken('+1 hour'), 0, -20)],
        ];
    }

    #[DataProvider('invalidAuthorizationProvider')]
    public function testHandlerIsNotCalledForAnInvalidToken(?string $authorization): void
    {
        $response = $this->processRejected($this->createServer(), $this->createRequest($authorization));

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('access_denied', json_decode((string) $response->getBody(), true)['error']);
    }

    public function testHandlerIsNotCalledForARevokedToken(): void
    {
        $response = $this->processRejected(
            $this->createServer(true),
            $this->createRequest('Bearer ' . self::createToken('+1 hour'))
        );

        self::assertSame(401, $response->getStatusCode());
    }

    public function testEveryErrorHasItsOwnResponse(): void
    {
        $middleware = new ResourceServerRequestMiddleware($this->createServer(), new ResponseFactory());
        $handler = $this->createMock(RequestHandlerInterface::class);

        $first = $middleware->process($this->createRequest(null), $handler);
        $second = $middleware->process($this->createRequest(null), $handler);

        self::assertNotSame($first, $second);
        self::assertSame((string) $first->getBody(), (string) $second->getBody());
    }

    public function testErrorOfACustomValidator(): void
    {
        $validator = $this->createMock(AuthorizationValidatorInterface::class);
        $validator->method('validateAuthorization')->willThrowException(
            new OAuthServerException('Try again later', 99, 'temporarily_unavailable', 503)
        );

        $response = $this->processRejected($this->createServer(false, $validator), $this->createRequest(null));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('temporarily_unavailable', json_decode((string) $response->getBody(), true)['error']);
    }

    public function testOtherExceptionsOfTheValidationAreNotCaught(): void
    {
        $exception = new RuntimeException('Database unavailable');
        $validator = $this->createMock(AuthorizationValidatorInterface::class);
        $validator->method('validateAuthorization')->willThrowException($exception);

        $this->expectExceptionObject($exception);

        $this->processRejected($this->createServer(false, $validator), $this->createRequest(null));
    }

    /**
     * @return array<string, array{Throwable}>
     */
    public static function handlerExceptionProvider(): array
    {
        return [
            'OAuth error' => [OAuthServerException::accessDenied('The token lacks a scope')],
            'other error' => [new RuntimeException('Handler failed')],
        ];
    }

    #[DataProvider('handlerExceptionProvider')]
    public function testExceptionsOfTheHandlerAreNotCaught(Throwable $exception): void
    {
        $responseFactory = $this->createMock(ResponseFactoryInterface::class);
        $responseFactory->expects(self::never())->method('createResponse');

        $middleware = new ResourceServerRequestMiddleware($this->createServer(), $responseFactory);

        try {
            $middleware->process(
                $this->createRequest('Bearer ' . self::createToken('+1 hour')),
                $this->createHandler(static fn (): ResponseInterface => throw $exception)
            );
            self::fail('The exception was caught');
        } catch (Throwable $caught) {
            self::assertSame($exception, $caught);
        }
    }

    public function testRejectedRequestGetsTheBearerChallenge(): void
    {
        $server = $this->createServer();
        $server->setBearerChallenge(new BearerChallenge('api'));

        $withoutToken = $this->processRejected($server, $this->createRequest(null));
        $expired = $this->processRejected($server, $this->createRequest('Bearer ' . self::createToken('-1 hour')));

        self::assertSame('Bearer realm="api"', $withoutToken->getHeaderLine('WWW-Authenticate'));
        self::assertSame(401, $expired->getStatusCode());
        self::assertStringContainsString('error="invalid_token"', $expired->getHeaderLine('WWW-Authenticate'));
    }

    public function testStepUpErrorsOfTheHandlerAreNotCaught(): void
    {
        $server = $this->createServer();
        $server->setBearerChallenge(new BearerChallenge('api'));
        $middleware = new ResourceServerRequestMiddleware($server, new ResponseFactory());
        $request = $this->createRequest('Bearer ' . self::createToken('+1 hour'));

        $errors = [
            'insufficient_scope' => static fn () => throw $server->insufficientScope(['write']),
            'insufficient_user_authentication' => static function (ServerRequestInterface $request) use ($server): ResponseInterface {
                $server->requireAuthentication($request, ['mfa']);

                return new Response();
            },
        ];

        foreach ($errors as $errorType => $handle) {
            try {
                $middleware->process($request, $this->createHandler($handle));
                self::fail('The exception was caught');
            } catch (OAuthServerException $exception) {
                $response = $exception->generateHttpResponse(new Response());

                self::assertSame($errorType, $exception->getErrorType());
                self::assertStringContainsString('error="' . $errorType . '"', $response->getHeaderLine('WWW-Authenticate'));
            }
        }
    }

    private function processRejected(ResourceServer $server, ServerRequestInterface $request): ResponseInterface
    {
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        return (new ResourceServerRequestMiddleware($server, new ResponseFactory()))->process($request, $handler);
    }

    private function createServer(
        bool $revoked = false,
        ?AuthorizationValidatorInterface $validator = null
    ): ResourceServer {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('isAccessTokenRevoked')->willReturn($revoked);

        return new ResourceServer($accessTokenRepository, 'file://' . __DIR__ . '/../Stubs/public.key', $validator);
    }

    private function createRequest(?string $authorization): ServerRequestInterface
    {
        $request = new ServerRequest();

        return $authorization === null ? $request : $request->withHeader('Authorization', $authorization);
    }

    /**
     * @param Closure(ServerRequestInterface): ResponseInterface $handle
     */
    private function createHandler(Closure $handle): RequestHandlerInterface
    {
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::once())->method('handle')->willReturnCallback($handle);

        return $handler;
    }

    private static function createToken(string $expiry): string
    {
        $client = new ClientEntity();
        $client->setIdentifier('clientName');

        $scope = new ScopeEntity();
        $scope->setIdentifier('photos:read');

        $accessToken = new AccessTokenEntity();
        $accessToken->setIdentifier('test');
        $accessToken->setUserIdentifier('123');
        $accessToken->setExpiryDateTime(new DateTimeImmutable($expiry));
        $accessToken->setClient($client);
        $accessToken->addScope($scope);
        $accessToken->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        return $accessToken->toString();
    }
}
