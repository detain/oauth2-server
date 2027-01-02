<?php

declare(strict_types=1);

namespace LeagueTests\RedirectUriValidators;

use League\OAuth2\Server\RedirectUriValidators\RedirectUriValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class RedirectUriValidatorTest extends TestCase
{
    public function testInvalidNonLoopbackUri(): void
    {
        $validator = new RedirectUriValidator([
            'https://example.com:8443/endpoint',
            'https://example.com/different/endpoint',
        ]);

        $invalidRedirectUri = 'https://example.com/endpoint';

        self::assertFalse(
            $validator->validateRedirectUri($invalidRedirectUri),
            'Non loopback URI must match in every part'
        );
    }

    public function testValidNonLoopbackUri(): void
    {
        $validator = new RedirectUriValidator([
            'https://example.com:8443/endpoint',
            'https://example.com/different/endpoint',
        ]);

        $validRedirectUri = 'https://example.com:8443/endpoint';

        self::assertTrue(
            $validator->validateRedirectUri($validRedirectUri),
            'Redirect URI must be valid when matching in every part'
        );
    }

    public function testInvalidLoopbackUri(): void
    {
        $validator = new RedirectUriValidator('http://127.0.0.1:8443/endpoint');

        $invalidRedirectUri = 'http://127.0.0.1:8443/different/endpoint';

        self::assertFalse(
            $validator->validateRedirectUri($invalidRedirectUri),
            'Valid loopback redirect URI can change only the port number'
        );
    }

    public function testValidLoopbackUri(): void
    {
        $validator = new RedirectUriValidator('http://127.0.0.1:8443/endpoint');

        $validRedirectUri = 'http://127.0.0.1:8080/endpoint';

        self::assertTrue(
            $validator->validateRedirectUri($validRedirectUri),
            'Loopback redirect URI can change the port number'
        );
    }

    public function testValidIpv6LoopbackUri(): void
    {
        $validator = new RedirectUriValidator('http://[::1]:8443/endpoint');

        $validRedirectUri = 'http://[::1]:8080/endpoint';

        self::assertTrue(
            $validator->validateRedirectUri($validRedirectUri),
            'Loopback redirect URI can change the port number'
        );
    }

    public function testCanValidateUrn(): void
    {
        $validator = new RedirectUriValidator('urn:ietf:wg:oauth:2.0:oob');

        self::assertTrue(
            $validator->validateRedirectUri('urn:ietf:wg:oauth:2.0:oob'),
            'An invalid pre-registered urn was provided'
        );
    }

    public function canValidateCustomSchemeHost(): void
    {
        $validator = new RedirectUriValidator('msal://redirect');

        self::assertTrue(
            $validator->validateRedirectUri('msal://redirect'),
            'An invalid, pre-registered, custom scheme uri was provided'
        );
    }

    public function canValidateCustomSchemePath(): void
    {
        $validator = new RedirectUriValidator('com.example.app:/oauth2redirect/example-provider');

        self::assertTrue(
            $validator->validateRedirectUri('com.example.app:/oauth2redirect/example-provider'),
            'An invalid, pre-registered, custom scheme uri was provided'
        );
    }

    /**
     * @param list<string> $allowedRedirectUris
     */
    #[DataProvider('provideUnparsableRedirectUris')]
    public function testUnparsableAllowedUriIsSkipped(array $allowedRedirectUris, bool $valid): void
    {
        $validator = new RedirectUriValidator($allowedRedirectUris);

        self::assertSame($valid, $validator->validateRedirectUri('http://127.0.0.1:8080/endpoint'));
    }

    /**
     * @return iterable<string, array{list<string>, bool}>
     */
    public static function provideUnparsableRedirectUris(): iterable
    {
        yield 'only an unparsable one' => [['http://['], false];
        yield 'before a valid one' => [['http://[', 'http://127.0.0.1/endpoint'], true];
        yield 'before another one' => [['http://ex%zz/', 'http://127.0.0.1/different/endpoint'], false];
    }

    #[DataProvider('provideLocalhostUris')]
    public function testLocalhost(string $allowedRedirectUri, string $redirectUri, bool $valid): void
    {
        $validator = new RedirectUriValidator([$allowedRedirectUri, 'http://127.0.0.1/ip'], true);

        self::assertSame($valid, $validator->validateRedirectUri($redirectUri));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function provideLocalhostUris(): iterable
    {
        $uri = 'http://localhost/callback';

        yield 'without a port' => [$uri, $uri, true];
        yield 'any port' => [$uri, 'http://localhost:54321/callback', true];
        yield 'highest port' => [$uri, 'http://localhost:65535/callback', true];
        yield 'another port than the registered one' => ['http://localhost:3000/callback', 'http://localhost:3001/callback', true];
        yield 'no port instead of the registered one' => ['http://localhost:3000/callback', $uri, true];
        yield 'query' => ['http://localhost/callback?a=b', 'http://localhost:1234/callback?a=b', true];
        yield 'without a path' => ['http://localhost', 'http://localhost:1234', true];

        yield 'port that is too high' => [$uri, 'http://localhost:65536/callback', false];
        yield 'port zero' => [$uri, 'http://localhost:0/callback', false];
        yield 'port with a leading zero' => [$uri, 'http://localhost:080/callback', false];
        yield 'empty port' => [$uri, 'http://localhost:/callback', false];
        yield 'another path' => [$uri, 'http://localhost:1234/callback/', false];
        yield 'another query' => [$uri, 'http://localhost:1234/callback?a=b', false];
        yield 'fragment' => [$uri, 'http://localhost:1234/callback#a', false];
        yield 'https' => [$uri, 'https://localhost:1234/callback', false];
        yield 'registered with https' => ['https://localhost/callback', 'https://localhost:1234/callback', false];
        yield 'longer host' => [$uri, 'http://localhost.evil.example/callback', false];
        yield 'longer host with a port' => [$uri, 'http://localhost.evil.example:1234/callback', false];
        yield 'trailing dot' => [$uri, 'http://localhost.:1234/callback', false];
        yield 'subdomain' => [$uri, 'http://evil.localhost:1234/callback', false];
        yield 'localhost as user' => [$uri, 'http://localhost@evil.example/callback', false];
        yield 'localhost as user with a password' => [$uri, 'http://localhost:1234@evil.example/callback', false];
        yield 'user' => [$uri, 'http://user@localhost:1234/callback', false];
        yield 'backslash' => [$uri, 'http://localhost:1234\@evil.example/callback', false];
        yield 'backslash in the host' => [$uri, 'http://localhost\.evil.example/callback', false];
        yield 'line break' => [$uri, "http://localhost:12\n34/callback", false];
        yield 'line break at the end' => [$uri, "http://localhost:1234/callback\n", false];
        yield 'IP address' => [$uri, 'http://127.0.0.1:1234/callback', false];
        yield 'localhost instead of the IP address' => [$uri, 'http://localhost:1234/ip', false];
    }

    public function testLocalhostPortMattersByDefault(): void
    {
        $validator = new RedirectUriValidator('http://localhost/callback');

        self::assertTrue($validator->validateRedirectUri('http://localhost/callback'));
        self::assertFalse($validator->validateRedirectUri('http://localhost:1234/callback'));
    }
}
