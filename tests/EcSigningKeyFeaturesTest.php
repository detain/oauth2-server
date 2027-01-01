<?php

declare(strict_types=1);

namespace LeagueTests;

use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenType;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CustomCryptKey;
use LeagueTests\Stubs\ExchangedAccessTokenEntity;
use LeagueTests\Stubs\KeyPair;
use LeagueTests\Stubs\ResourceRestrictedJwtProfileAccessTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\TokenExchangePolicy;
use LeagueTests\TokenExchange\JwtFactory;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;
use function base64_decode;
use function explode;
use function hash_hmac;
use function in_array;
use function json_decode;
use function str_repeat;
use function strtr;

/**
 * EC signing keys together with RFC 9068 tokens, introspection, revocation and token exchange.
 */
class EcSigningKeyFeaturesTest extends TestCase
{
    private const ISSUER = 'https://as.example.com';

    private const API = 'https://api.example.com';

    /** @var list<string> */
    private array $revoked = [];

    /** @var list<string> */
    private array $stored = [];

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function provideKeys(): iterable
    {
        foreach (['ES256' => 'prime256v1', 'ES384' => 'secp384r1', 'ES512' => 'secp521r1'] as $algorithm => $curve) {
            yield "{$algorithm}, default tokens" => [$curve, $algorithm, false];
            yield "{$algorithm}, RFC 9068 tokens" => [$curve, $algorithm, true];
        }
    }

    #[DataProvider('provideKeys')]
    public function testIntrospectionAndRevocation(string $curve, string $algorithm, bool $jwtProfile): void
    {
        $token = $this->issueToken($curve, $jwtProfile);

        self::assertSame($algorithm, self::getHeader($token)['alg']);

        $claims = $this->introspect($curve, $token);

        self::assertTrue($claims['active']);
        self::assertSame('gateway', $claims['client_id']);
        self::assertSame($this->stored[0], $claims['jti']);

        $this->revoke($curve, $token);

        self::assertSame([$this->stored[0]], $this->revoked);
        self::assertSame(['active' => false], $this->introspect($curve, $token));
    }

    #[DataProvider('provideKeys')]
    public function testForgedTokensAreNeitherActiveNorRevoked(string $curve, string $algorithm, bool $jwtProfile): void
    {
        $headers = $jwtProfile ? ['typ' => 'at+jwt'] : [];

        foreach (self::forgeTokens($curve, $algorithm, $headers) as $case => $token) {
            self::assertSame(['active' => false], $this->introspect($curve, $token), $case);

            $this->revoke($curve, $token);

            self::assertSame([], $this->revoked, $case);
        }
    }

    public function testJwtProfileTokenValidator(): void
    {
        $token = $this->issueToken('prime256v1', true);

        self::assertSame(['typ' => 'at+jwt', 'alg' => 'ES256'], self::getHeader($token));

        $validator = $this->createJwtProfileTokenValidator(KeyPair::ec('prime256v1')->public);
        $request = $validator->validateAuthorization(
            (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $token)
        );

        self::assertSame('gateway', $request->getAttribute('oauth_client_id'));
        self::assertSame([self::API], $request->getAttribute('oauth_audience'));

        $forgedTokens = self::forgeTokens('prime256v1', 'ES256', ['typ' => 'at+jwt']);
        $forgedTokens['ES256 token for an RSA key'] = $token;

        foreach ($forgedTokens as $case => $forgedToken) {
            $publicKey = $forgedToken === $token ? KeyPair::rsa()->public : KeyPair::ec('prime256v1')->public;

            try {
                $this->createJwtProfileTokenValidator($publicKey)->validateAuthorization(
                    (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $forgedToken)
                );
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_token', $exception->getErrorType(), $case);
                self::assertMatchesRegularExpression('/could not be (verified|parsed)$/', (string) $exception->getHint(), $case);

                continue;
            }

            self::fail('The token was accepted: ' . $case);
        }
    }

    #[DataProvider('provideKeys')]
    public function testTokenExchange(string $curve, string $algorithm, bool $jwtProfile): void
    {
        $subjectToken = $this->issueToken($curve, $jwtProfile);
        $token = $this->exchange($curve, $jwtProfile, $subjectToken);

        self::assertSame($algorithm, self::getHeader($token)['alg']);
        self::assertTrue($this->introspect($curve, $token)['active']);
        self::assertCount(2, $this->stored);
    }

    #[DataProvider('provideKeys')]
    public function testForgedTokensAreNotExchanged(string $curve, string $algorithm, bool $jwtProfile): void
    {
        foreach (self::forgeTokens($curve, $algorithm, $jwtProfile ? ['typ' => 'at+jwt'] : []) as $case => $token) {
            try {
                $this->exchange($curve, $jwtProfile, $token);
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_request', $exception->getErrorType(), $case);
                self::assertSame([], $this->stored, $case);

                continue;
            }

            self::fail('The token was exchanged: ' . $case);
        }
    }

    public function testUnusableKeysFailInTheConstructors(): void
    {
        foreach ([KeyPair::ec('secp256k1')->public, KeyPair::shortRsa()->public, KeyPair::rsa()->private] as $contents) {
            foreach ([$contents, new CryptKey($contents), new CustomCryptKey($contents)] as $key) {
                $constructors = [
                    fn () => $this->createTokenServer($key),
                    fn () => $this->createJwtProfileTokenValidator($key),
                    fn () => new IssuedAccessTokenValidator($this->createAccessTokenRepository(false), $key),
                ];

                foreach ($constructors as $constructor) {
                    try {
                        $constructor();
                    } catch (LogicException $exception) {
                        self::assertStringStartsWith('Public key ', $exception->getMessage());

                        continue;
                    }

                    self::fail('The key was accepted');
                }
            }
        }
    }

    /**
     * Tokens with the claims of a valid one, which the given key did not sign with its own algorithm.
     *
     * @param array<string, string> $headers
     *
     * @return array<string, string>
     */
    private static function forgeTokens(string $curve, string $algorithm, array $headers): array
    {
        $claims = [
            'aud' => isset($headers['typ']) ? self::API : 'gateway',
            'iss' => self::ISSUER,
            'client_id' => 'gateway',
            'sub' => 'gateway',
            'scope' => '',
            'scopes' => [],
        ];

        $unsecured = explode('.', JwtFactory::create($claims, ['alg' => 'none'] + $headers));
        $hmac = explode('.', JwtFactory::create($claims, ['alg' => 'HS256'] + $headers));
        $signature = hash_hmac('sha256', $hmac[0] . '.' . $hmac[1], KeyPair::ec($curve)->public, true);

        $forTheKey = explode('.', JwtFactory::create($claims, ['alg' => $algorithm] + $headers));
        $zeros = str_repeat("\0", ['ES256' => 64, 'ES384' => 96, 'ES512' => 132][$algorithm]);

        return [
            'signed with an RSA key' => JwtFactory::create($claims, $headers),
            'signed with an RSA key, but with the expected algorithm' => JwtFactory::create(
                $claims,
                ['alg' => $algorithm] + $headers
            ),
            'unsecured' => $unsecured[0] . '.' . $unsecured[1] . '.',
            'public key as HMAC secret' => $hmac[0] . '.' . $hmac[1] . '.' . JwtFactory::encode($signature),
            'zeros' => $forTheKey[0] . '.' . $forTheKey[1] . '.' . JwtFactory::encode($zeros),
        ];
    }

    private function issueToken(string $curve, bool $jwtProfile): string
    {
        return $this->requestToken($curve, $jwtProfile, ['grant_type' => 'client_credentials']);
    }

    private function exchange(string $curve, bool $jwtProfile, string $subjectToken): string
    {
        return $this->requestToken($curve, $jwtProfile, [
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'subject_token' => $subjectToken,
            'subject_token_type' => TokenType::ACCESS_TOKEN,
        ]);
    }

    /**
     * @param array<string, string> $parameters
     */
    private function requestToken(string $curve, bool $jwtProfile, array $parameters): string
    {
        $scopes = self::createStub(ScopeRepositoryInterface::class);
        $scopes->method('getScopeEntityByIdentifier')->willReturn(new ScopeEntity());
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $accessTokens = $this->createAccessTokenRepository($jwtProfile);

        $exchange = new TokenExchangeGrant(
            new TokenExchangePolicy(static fn () => TokenExchangeApproval::impersonation())
        );
        $exchange->enableSubjectTokenType(
            TokenType::ACCESS_TOKEN,
            new IssuedAccessTokenValidator($accessTokens, KeyPair::ec($curve)->public)
        );

        $server = new AuthorizationServer(
            $this->createClientRepository(),
            $accessTokens,
            $scopes,
            KeyPair::ec($curve)->private,
            'key'
        );
        $server->enableGrantType(new ClientCredentialsGrant(), new DateInterval('PT5M'));
        $server->enableGrantType($exchange, new DateInterval('PT5M'));

        $response = $server->respondToAccessTokenRequest(
            (new ServerRequest())->withParsedBody(
                $parameters + ['client_id' => 'gateway', 'client_secret' => 'secret']
            ),
            new Response()
        );

        return json_decode((string) $response->getBody(), true)['access_token'];
    }

    /**
     * @return array<string, mixed>
     */
    private function introspect(string $curve, string $token): array
    {
        $response = $this->createTokenServer(KeyPair::ec($curve)->public)->respondToTokenIntrospectionRequest(
            self::createTokenRequest($token),
            new Response()
        );

        return json_decode((string) $response->getBody(), true);
    }

    private function revoke(string $curve, string $token): void
    {
        $response = $this->createTokenServer(KeyPair::ec($curve)->public)->respondToTokenRevocationRequest(
            self::createTokenRequest($token),
            new Response()
        );

        self::assertSame(200, $response->getStatusCode());
    }

    private static function createTokenRequest(string $token): ServerRequest
    {
        return (new ServerRequest())->withParsedBody([
            'client_id' => 'gateway',
            'client_secret' => 'secret',
            'token' => $token,
        ]);
    }

    private function createTokenServer(CryptKey|CustomCryptKey|string $publicKey): TokenServer
    {
        return new TokenServer(
            $this->createClientRepository(),
            $this->createAccessTokenRepository(false),
            self::createStub(RefreshTokenRepositoryInterface::class),
            $publicKey,
            'key'
        );
    }

    private function createJwtProfileTokenValidator(CryptKey|CustomCryptKey|string $publicKey): JwtProfileTokenValidator
    {
        return new JwtProfileTokenValidator(
            $this->createAccessTokenRepository(true),
            $publicKey,
            self::ISSUER,
            self::API
        );
    }

    private function createClientRepository(): ClientRepositoryInterface
    {
        $client = new ClientEntity();
        $client->setIdentifier('gateway');
        $client->setConfidential();

        $repository = self::createStub(ClientRepositoryInterface::class);
        $repository->method('getClientEntity')->willReturn($client);
        $repository->method('validateClient')->willReturn(true);

        return $repository;
    }

    private function createAccessTokenRepository(bool $jwtProfile): AccessTokenRepositoryInterface
    {
        $repository = self::createStub(AccessTokenRepositoryInterface::class);
        $repository->method('getNewToken')->willReturnCallback(
            static function (ClientEntityInterface $client, array $scopes, ?string $user) use ($jwtProfile): AccessTokenEntityInterface {
                $token = new ExchangedAccessTokenEntity();

                if ($jwtProfile) {
                    $token = new ResourceRestrictedJwtProfileAccessTokenEntity();
                    $token->setIssuer(self::ISSUER);
                    $token->setDefaultAudience(self::API);
                }

                $token->setClient($client);
                array_map($token->addScope(...), $scopes);

                if ($user !== null && $user !== '') {
                    $token->setUserIdentifier($user);
                }

                return $token;
            }
        );
        $repository->method('persistNewAccessToken')->willReturnCallback(function (AccessTokenEntityInterface $token): void {
            $this->stored[] = $token->getIdentifier();
        });
        $repository->method('revokeAccessToken')->willReturnCallback(function (string $identifier): void {
            $this->revoked[] = $identifier;
        });
        $repository->method('isAccessTokenRevoked')->willReturnCallback(
            fn (string $identifier): bool => in_array($identifier, $this->revoked, true)
        );

        return $repository;
    }

    /**
     * @return array<string, mixed>
     */
    private static function getHeader(string $token): array
    {
        return json_decode((string) base64_decode(strtr(explode('.', $token)[0], '-_', '+/'), true), true);
    }
}
