<?php

declare(strict_types=1);

namespace LeagueTests;

use Closure;
use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\StreamFactory;
use Laminas\Diactoros\Uri;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\RepeatedParameters;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\PushedAuthorizationRequestRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\TokenServer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DoesNotPerformAssertions;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function parse_str;
use function str_repeat;

/**
 * RFC 6749, sections 3.1 and 3.2: request parameters must not be included more than once.
 */
class RepeatedParametersTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideRepeatedParameters(): iterable
    {
        yield 'another value' => ['scope=a&x=y&scope=b', 'scope'];
        yield 'same value' => ['scope=a&scope=a', 'scope'];
        yield 'empty values' => ['scope=&scope', 'scope'];
        yield 'encoded name' => ['scope=a&sc%6Fpe=b', 'scope'];
        yield 'name that PHP changes' => ['client_id=a&client.id=b', 'client_id'];
        yield 'leading space' => ['scope=a&+scope=b', 'scope'];
        yield 'string and array' => ['scope=a&scope%5B%5D=b', 'scope'];
        yield 'array and string' => ['scope[]=a&scope=b', 'scope'];
        yield 'unknown to this library' => ['foo=a&foo=b', 'foo'];
        yield 'number' => ['1=a&1=b', '1'];
        yield 'only allowed in a token exchange' => ['audience=a&audience=b', 'audience'];
        yield 'after many others' => ['scope=a' . str_repeat('&', 5000) . '&scope=b', 'scope'];
        yield 'control characters' => ['a%0D%0Ab=1&a%0D%0Ab=2', 'a%0D%0Ab'];
    }

    #[DataProvider('provideRepeatedParameters')]
    public function testRepeatedParameter(string $encoded, string $name): void
    {
        foreach ([self::refuseInBody(...), self::refuseInQuery(...)] as $refuse) {
            $exception = self::catchException(static fn () => $refuse($encoded, ['resource']));

            self::assertSame('invalid_request', $exception->getErrorType());
            self::assertSame(400, $exception->getHttpStatusCode());
            self::assertSame('The `' . $name . '` parameter must not be repeated', $exception->getHint());
            self::assertFalse($exception->hasRedirect());
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAcceptedParameters(): iterable
    {
        yield 'nothing' => [''];
        yield 'different ones' => ['scope=a&state=b&client_id=c'];
        yield 'similar names' => ['scope=a&scopes=b&my_scope=c&Scope=d'];
        yield 'same name in a value' => ['scope=scope%3Da%26scope%3Db&state=scope=a'];
        yield 'repeatable' => ['resource=a&resource=b&resource[]=c'];
        yield 'array' => ['list[]=a&list[]=b&list[x]=c'];
        yield 'without a name' => ['=a&=b&&&'];
    }

    #[DataProvider('provideAcceptedParameters')]
    #[DoesNotPerformAssertions]
    public function testAcceptedParameters(string $encoded): void
    {
        self::refuseInBody($encoded, ['resource']);
        self::refuseInQuery($encoded, ['resource']);
    }

    #[DoesNotPerformAssertions]
    public function testParameterThatWasRemovedFromTheParsedOnes(): void
    {
        RepeatedParameters::refuseInQuery(
            (new ServerRequest())->withUri(new Uri('https://as.example.com/?x=1&x=2&y=3'))->withQueryParams(['y' => '3'])
        );
    }

    #[DoesNotPerformAssertions]
    public function testBodyThatIsNotAForm(): void
    {
        RepeatedParameters::refuseInBody(self::formRequest('scope=a&scope=b')->withHeader('Content-Type', 'text/plain'));
    }

    public function testLimits(): void
    {
        $request = self::formRequest('a=1');
        $longest = (new StreamFactory())->createStream(str_repeat('a=1&', 10000));

        RepeatedParameters::refuseInBody($request->withBody($longest), ['a']);

        foreach ([str_repeat('a=1&', 10001), 'a=' . str_repeat('a', 8388607)] as $body) {
            $request = $request->withBody((new StreamFactory())->createStream($body));
            $exception = self::catchException(static fn () => RepeatedParameters::refuseInBody($request, ['a']));

            self::assertSame('invalid_request', $exception->getErrorType());
            self::assertSame(413, $exception->getHttpStatusCode());
        }
    }

    public function testPositionInTheBodyIsKept(): void
    {
        $request = self::formRequest('scope=a');
        $request->getBody()->seek(3);

        RepeatedParameters::refuseInBody($request);

        self::assertSame(3, $request->getBody()->tell());
    }

    /**
     * All endpoints refuse the request before anything else happens with it.
     */
    public function testEndpoints(): void
    {
        $server = $this->createServer();
        $tokenServer = new TokenServer(
            $this->createUnusedClientRepository(),
            $this->createMock(AccessTokenRepositoryInterface::class),
            $this->createMock(RefreshTokenRepositoryInterface::class),
            'file://' . __DIR__ . '/Stubs/public.key',
            'encryption key'
        );
        $device = 'urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code';
        $requests = [
            fn () => $server->respondToAccessTokenRequest(
                self::formRequest('grant_type=client_credentials&client_id=a&client_id=b'),
                new Response()
            ),
            fn () => $server->respondToAccessTokenRequest(
                self::formRequest('grant_type=foo&grant_type=client_credentials&client_id=a'),
                new Response()
            ),
            fn () => $server->respondToDeviceAuthorizationRequest(
                self::formRequest('client_id=a&scope=a&scope=b&grant_type=' . $device),
                new Response()
            ),
            fn () => $server->validateAuthorizationRequest(
                self::queryRequest('response_type=code&client_id=a&redirect_uri=https://a.example&redirect_uri=https://b.example')
            ),
            fn () => $server->validateAuthorizationRequest(
                self::queryRequest('response_type=token&client_id=a&client_id=b')
            ),
            fn () => $server->validateAuthorizationRequest(
                self::queryRequest('client_id=a&client_id=b&request_uri=urn:ietf:params:oauth:request_uri:x')
            ),
            fn () => $tokenServer->respondToTokenRevocationRequest(
                self::formRequest('client_id=a&token=a&token=b'),
                new Response()
            ),
            fn () => $tokenServer->respondToTokenIntrospectionRequest(
                self::formRequest('client_id=a&token=a&token=b'),
                new Response()
            ),
        ];

        foreach ($requests as $request) {
            $exception = self::catchException($request);

            self::assertSame('invalid_request', $exception->getErrorType());
            self::assertStringContainsString('must not be repeated', (string) $exception->getHint());
        }
    }

    private function createUnusedClientRepository(): ClientRepositoryInterface
    {
        $clients = $this->createMock(ClientRepositoryInterface::class);
        $clients->expects(self::never())->method('getClientEntity');
        $clients->expects(self::never())->method('validateClient');

        return $clients;
    }

    private function createServer(): AuthorizationServer
    {
        $server = new AuthorizationServer(
            $this->createUnusedClientRepository(),
            $this->createMock(AccessTokenRepositoryInterface::class),
            $this->createMock(ScopeRepositoryInterface::class),
            'file://' . __DIR__ . '/Stubs/private.key',
            'encryption key'
        );
        $refreshTokens = $this->createMock(RefreshTokenRepositoryInterface::class);
        $ttl = new DateInterval('PT10M');
        $server->enableGrantType(new ClientCredentialsGrant());
        $server->enableGrantType(new AuthCodeGrant($this->createMock(AuthCodeRepositoryInterface::class), $refreshTokens, $ttl));
        $server->enableGrantType(new ImplicitGrant($ttl));
        $server->enableGrantType(new DeviceCodeGrant(
            $this->createMock(DeviceCodeRepositoryInterface::class),
            $refreshTokens,
            $ttl,
            'https://as.example.com/device'
        ));
        $server->enablePushedAuthorizationRequests(
            $this->createMock(PushedAuthorizationRequestRepositoryInterface::class)
        );

        return $server;
    }

    /**
     * @param string[] $repeatable
     */
    private static function refuseInBody(string $encoded, array $repeatable): void
    {
        RepeatedParameters::refuseInBody(self::formRequest($encoded), $repeatable);
    }

    /**
     * @param string[] $repeatable
     */
    private static function refuseInQuery(string $encoded, array $repeatable): void
    {
        RepeatedParameters::refuseInQuery(self::queryRequest($encoded), $repeatable);
    }

    private static function formRequest(string $body): ServerRequestInterface
    {
        parse_str($body, $parsed);

        return (new ServerRequest())
            ->withMethod('POST')
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withParsedBody($parsed)
            ->withBody((new StreamFactory())->createStream($body));
    }

    private static function queryRequest(string $query): ServerRequestInterface
    {
        parse_str($query, $parsed);

        return (new ServerRequest())
            ->withUri((new Uri('https://as.example.com/authorize'))->withQuery($query))
            ->withQueryParams($parsed);
    }

    private static function catchException(Closure $callback): OAuthServerException
    {
        try {
            $callback();
        } catch (OAuthServerException $exception) {
            return $exception;
        }

        self::fail('The request was accepted');
    }
}
