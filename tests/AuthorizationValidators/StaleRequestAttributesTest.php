<?php

declare(strict_types=1);

namespace LeagueTests\AuthorizationValidators;

use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\DPoP\DPoPTokenBinding;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\TokenExchange\JwtFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function array_fill_keys;
use function array_keys;
use function array_merge;
use function sort;

/**
 * An attribute that was there before must not be mistaken for a property of the access token, whichever validator sets it.
 */
class StaleRequestAttributesTest extends TestCase
{
    private const PUBLIC_KEY = 'file://' . __DIR__ . '/../Stubs/public.key';
    private const URI = 'https://api.example.com/';

    private const ALWAYS = ['oauth_access_token_id', 'oauth_client_id', 'oauth_user_id', 'oauth_scopes'];
    private const OPTIONAL = [
        'oauth_acr',
        'oauth_actor',
        'oauth_audience',
        'oauth_auth_time',
        'oauth_dpop_jkt',
        'oauth_resource_indicators',
    ];

    /**
     * @return iterable<string, array{bool, bool, bool}>
     */
    public static function provideServers(): iterable
    {
        yield 'default' => [false, false, false];
        yield 'default, DPoP enabled' => [false, true, false];
        yield 'default, DPoP used' => [false, true, true];
        yield 'RFC 9068' => [true, false, false];
        yield 'RFC 9068, DPoP enabled' => [true, true, false];
        yield 'RFC 9068, DPoP used' => [true, true, true];
    }

    #[DataProvider('provideServers')]
    public function testOnlyAttributesOfTheAccessTokenRemain(bool $jwtProfile, bool $dpopEnabled, bool $dpopUsed): void
    {
        $repository = self::createStub(AccessTokenRepositoryInterface::class);
        $server = new ResourceServer(
            $repository,
            self::PUBLIC_KEY,
            $jwtProfile ? new JwtProfileTokenValidator($repository, self::PUBLIC_KEY, 'https://as.example.com', self::URI) : null
        );

        if ($dpopEnabled) {
            $server->enableDPoP(new DPoPProofValidator(new InMemoryDPoPProofRepository(), null));
        }

        $key = new DPoPKey();
        $claims = $dpopUsed ? ['cnf' => ['jkt' => $key->getThumbprint()]] : [];
        $token = $jwtProfile
            ? JwtFactory::create(
                $claims + ['iss' => 'https://as.example.com', 'aud' => self::URI, 'client_id' => 'c', 'scopes' => null],
                ['typ' => 'at+jwt']
            )
            : JwtFactory::create($claims);

        $request = new ServerRequest([], [], self::URI, 'GET');
        $request = $dpopUsed
            ? $request
                ->withHeader('Authorization', 'DPoP ' . $token)
                ->withHeader('DPoP', $key->createResourceProof('GET', self::URI, $token))
            : $request->withHeader('Authorization', 'Bearer ' . $token);

        foreach (array_fill_keys(array_merge(self::ALWAYS, self::OPTIONAL), 'stale') as $name => $value) {
            $request = $request->withAttribute($name, $value);
        }

        $attributes = $server->validateAuthenticatedRequest($request)->getAttributes();

        self::assertNotContains('stale', $attributes);

        $expected = array_merge(self::ALWAYS, $jwtProfile ? ['oauth_audience'] : [], $dpopUsed ? ['oauth_dpop_jkt'] : []);
        $names = array_keys($attributes);
        sort($expected);
        sort($names);
        self::assertSame($expected, $names);
    }

    public function testValidatorOfTheApplication(): void
    {
        $validator = self::createStub(AuthorizationValidatorInterface::class);
        $validator->method('validateAuthorization')->willReturnCallback(
            static function (ServerRequestInterface $request): ServerRequestInterface {
                DPoPTokenBinding::check($request, null);

                return $request;
            }
        );

        $server = new ResourceServer(
            self::createStub(AccessTokenRepositoryInterface::class),
            self::PUBLIC_KEY,
            $validator
        );
        $server->enableDPoP(new DPoPProofValidator(new InMemoryDPoPProofRepository(), null));

        $request = (new ServerRequest([], [], self::URI, 'GET'))
            ->withHeader('Authorization', 'Bearer opaque')
            ->withAttribute('oauth_dpop_jkt', 'stale');

        self::assertNull($server->validateAuthenticatedRequest($request)->getAttribute('oauth_dpop_jkt'));
    }
}
