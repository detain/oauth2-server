<?php

declare(strict_types=1);

namespace LeagueTests;

use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\Uri;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\DelegatedTokenInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\AuthenticationContextAwareTrait;
use League\OAuth2\Server\Entities\Traits\DelegatedTokenTrait;
use League\OAuth2\Server\Entities\Traits\DPoPBoundTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\JwtProfileAccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\MayActTokenTrait;
use League\OAuth2\Server\Entities\Traits\ResourceRestrictedTokenTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenResourcesEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenType;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DPoPClientEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\TokenExchangePolicy;
use LeagueTests\TokenExchange\JwtFactory;
use LogicException;
use PHPUnit\Framework\TestCase;

use function array_map;
use function json_decode;

/**
 * Token exchange together with RFC 9068 tokens, RFC 8707 resources, introspection and step up authentication.
 */
class TokenExchangeIntegrationTest extends TestCase
{
    private const API = 'https://api.example.com/v1';

    private const PUBLIC_KEY = 'file://' . __DIR__ . '/Stubs/public.key';

    private bool $clientRequiresDPoP = false;

    private function getClientRepository(): ClientRepositoryInterface
    {
        $client = $this->clientRequiresDPoP ? new DPoPClientEntity() : new ClientEntity();
        $client->setIdentifier('gateway');
        $client->setConfidential();

        $repository = $this->createMock(ClientRepositoryInterface::class);
        $repository->method('getClientEntity')->willReturn($client);
        $repository->method('validateClient')->willReturn(true);

        return $repository;
    }

    private function getAccessTokenRepository(): AccessTokenRepositoryInterface
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->method('getNewToken')->willReturnCallback(
            static function (ClientEntityInterface $client, array $scopes, ?string $userIdentifier): AccessTokenEntityInterface {
                $token = new class () implements AccessTokenEntityInterface, AuthenticationContextAwareInterface, DelegatedTokenInterface, DPoPBoundTokenInterface, MayActTokenInterface, ResourceRestrictedTokenInterface {
                    use AuthenticationContextAwareTrait;
                    use DelegatedTokenTrait;
                    use DPoPBoundTokenTrait;
                    use EntityTrait;
                    use JwtProfileAccessTokenTrait;
                    use MayActTokenTrait;
                    use ResourceRestrictedTokenTrait;
                    use TokenEntityTrait;
                };
                $token->setIssuer('https://as.example.com');
                $token->setDefaultAudience('https://default.example.com');
                $token->setClient($client);
                array_map($token->addScope(...), $scopes);

                if ($userIdentifier !== null && $userIdentifier !== '') {
                    $token->setUserIdentifier($userIdentifier);
                }

                return $token;
            }
        );

        return $repository;
    }

    /**
     * @param class-string<TokenExchangeGrant> $grantClass
     */
    private function createServer(string $grantClass = TokenExchangeGrant::class): AuthorizationServer
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier('read');

        $scopes = $this->createMock(ScopeRepositoryInterface::class);
        $scopes->method('getScopeEntityByIdentifier')->willReturn($scope);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $grant = new $grantClass(
            new TokenExchangePolicy(static fn () => TokenExchangeApproval::delegation()->withResources([self::API]))
        );
        $grant->enableSubjectTokenType(
            TokenType::ACCESS_TOKEN,
            new IssuedAccessTokenValidator($this->getAccessTokenRepository(), self::PUBLIC_KEY)
        );

        $server = new AuthorizationServer(
            $this->getClientRepository(),
            $this->getAccessTokenRepository(),
            $scopes,
            'file://' . __DIR__ . '/Stubs/private.key',
            'key'
        );
        $server->enableGrantType($grant, new DateInterval('PT5M'));

        return $server;
    }

    private static function createRequest(): ServerRequest
    {
        return (new ServerRequest())->withParsedBody([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'client_id' => 'gateway',
            'client_secret' => 'secret',
            'subject_token' => JwtFactory::create(
                [
                    'aud' => ['https://gateway.example.com'],
                    'iss' => 'https://as.example.com',
                    'client_id' => 'frontend',
                    'scope' => 'read',
                    'scopes' => null,
                    'acr' => 'mfa',
                    'auth_time' => 1700000000,
                    'may_act' => ['client_id' => 'gateway'],
                ],
                ['typ' => 'at+jwt']
            ),
            'subject_token_type' => TokenType::ACCESS_TOKEN,
            'resource' => self::API,
        ]);
    }

    public function testJwtProfileToken(): void
    {
        $response = $this->createServer()->respondToAccessTokenRequest(self::createRequest(), new Response());
        $token = json_decode((string) $response->getBody(), true)['access_token'];

        $request = (new JwtProfileTokenValidator(
            $this->getAccessTokenRepository(),
            self::PUBLIC_KEY,
            'https://as.example.com',
            self::API
        ))->validateAuthorization((new ServerRequest())->withHeader('Authorization', 'Bearer ' . $token));

        self::assertSame('user1', $request->getAttribute('oauth_user_id'));
        self::assertSame('gateway', $request->getAttribute('oauth_client_id'));
        self::assertSame([self::API], $request->getAttribute('oauth_audience'));
        self::assertSame(['sub' => 'gateway', 'client_id' => 'gateway'], $request->getAttribute('oauth_actor'));
        self::assertSame('mfa', $request->getAttribute('oauth_acr'));
        self::assertSame(1700000000, $request->getAttribute('oauth_auth_time'));

        $introspection = (new TokenServer(
            $this->getClientRepository(),
            $this->getAccessTokenRepository(),
            $this->createMock(RefreshTokenRepositoryInterface::class),
            self::PUBLIC_KEY,
            'key'
        ))->respondToTokenIntrospectionRequest(
            (new ServerRequest())->withParsedBody(['client_id' => 'gateway', 'client_secret' => 'secret', 'token' => $token]),
            new Response()
        );

        $claims = json_decode((string) $introspection->getBody(), true);

        self::assertTrue($claims['active']);
        self::assertSame(['sub' => 'gateway', 'client_id' => 'gateway'], $claims['act']);
        self::assertSame(['client_id' => 'gateway'], $claims['may_act']);
    }

    public function testResourceListenerCanRefuse(): void
    {
        $server = $this->createServer();
        $server->getListenerRegistry()->subscribeTo(
            RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING,
            static function (RequestAccessTokenResourcesEvent $event): void {
                self::assertSame([self::API], $event->getResources());
                $event->denyRequest();
            }
        );

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(16);

        $server->respondToAccessTokenRequest(self::createRequest(), new Response());
    }

    public function testClientThatMustUseDPoP(): void
    {
        $this->clientRequiresDPoP = true;
        $override = new class (new TokenExchangePolicy(static fn () => null)) extends TokenExchangeGrant {
            /**
             * @param ScopeEntityInterface[] $scopes
             */
            protected function issueAccessToken(
                DateInterval $accessTokenTTL,
                ClientEntityInterface $client,
                string|null $userIdentifier,
                array $scopes = []
            ): AccessTokenEntityInterface {
                throw new LogicException('The requirement must be checked before');
            }
        };

        foreach ([TokenExchangeGrant::class, $override::class] as $grantClass) {
            try {
                $this->createServer($grantClass)->respondToAccessTokenRequest(self::createRequest(), new Response());
                self::fail('The client must send a DPoP proof');
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_dpop_proof', $exception->getErrorType());
            }
        }
    }

    public function testRefusedExchangeDoesNotUseUpTheDPoPProof(): void
    {
        $proofValidator = new DPoPProofValidator(new InMemoryDPoPProofRepository(), 'https://as.example.com');
        $refusingServer = $this->createServer();
        $refusingServer->enableDPoP($proofValidator);
        $refusingServer->getListenerRegistry()->subscribeTo(
            RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING,
            static fn (RequestAccessTokenResourcesEvent $event) => $event->denyRequest()
        );
        $server = $this->createServer();
        $server->enableDPoP($proofValidator);
        $request = self::createRequest()
            ->withMethod('POST')
            ->withUri(new Uri('https://as.example.com/token'))
            ->withHeader('DPoP', (new DPoPKey())->createProof('POST', 'https://as.example.com/token'));

        try {
            $refusingServer->respondToAccessTokenRequest($request, new Response());
            self::fail('The listener refuses the resource');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_target', $exception->getErrorType());
        }

        $response = $server->respondToAccessTokenRequest($request, new Response());

        self::assertSame('DPoP', json_decode((string) $response->getBody(), true)['token_type']);

        try {
            $server->respondToAccessTokenRequest($request, new Response());
            self::fail('The proof has been used');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_dpop_proof', $exception->getErrorType());
        }
    }
}
