<?php

declare(strict_types=1);

namespace LeagueTests;

use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\Traits\AuthenticationContextAwareTrait;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponse;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use PHPUnit\Framework\TestCase;

use function json_decode;
use function time;

class StepUpIntegrationTest extends TestCase
{
    public function testChallengeHasConfiguredParameters(): void
    {
        $server = new ResourceServer($this->createMock(AccessTokenRepositoryInterface::class), 'file://' . __DIR__ . '/Stubs/public.key');
        $server->setBearerChallenge(new BearerChallenge('api', 'https://api.example.com/.well-known/oauth-protected-resource'));

        try {
            $server->requireAuthentication(new ServerRequest(), ['mfa'], 5, errorDescription: 'Step up');
            self::fail('Not met');
        } catch (OAuthServerException $exception) {
            self::assertSame(
                'Bearer realm="api", error="insufficient_user_authentication", error_description="Step up", acr_values="mfa", max_age="5", '
                . 'resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"',
                $exception->getHttpHeaders()['WWW-Authenticate']
            );
        }
    }

    public function testJwtProfile(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $token = new class () extends JwtProfileAccessTokenEntity implements AuthenticationContextAwareInterface {
            use AuthenticationContextAwareTrait;
        };
        $token->setClient($client);
        $token->setIdentifier('id');
        $token->setUserIdentifier('user');
        $token->setIssuer('https://as.example.com');
        $token->setDefaultAudience('https://api.example.com');
        $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $token->setPrivateKey(new CryptKey('file://' . __DIR__ . '/Stubs/private.key'));
        $authTime = time() - 5;
        $token->setAuthenticationContext(new AuthenticationContext('mfa', new DateTimeImmutable('@' . $authTime)));

        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $key = 'file://' . __DIR__ . '/Stubs/public.key';
        $server = new ResourceServer($repository, $key, new JwtProfileTokenValidator($repository, $key, 'https://as.example.com', 'https://api.example.com'));
        $request = $server->validateAuthenticatedRequest((new ServerRequest())->withHeader('Authorization', 'Bearer ' . $token->toString()));
        $server->requireAuthentication($request, ['mfa'], 60);

        self::assertSame($authTime, $request->getAttribute('oauth_auth_time'));
    }

    public function testIntrospection(): void
    {
        $response = new IntrospectionResponse();
        $response->setActive(true);
        $response->setTokenType('access_token');
        $response->setTokenData(['aud' => 'client', 'acr' => 'mfa', 'auth_time' => 100]);
        $body = json_decode((string) $response->generateHttpResponse(new Response())->getBody(), true);

        self::assertSame('mfa', $body['acr']);
        self::assertSame(100, $body['auth_time']);
    }
}
