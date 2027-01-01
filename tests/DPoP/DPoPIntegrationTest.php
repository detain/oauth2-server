<?php

declare(strict_types=1);

namespace LeagueTests\DPoP;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\Traits\DPoPBoundTokenTrait;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Metadata\AuthorizationServerMetadata;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponse;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DPoPAccessTokenEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\InMemoryAuthCodeRepository;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use LeagueTests\Stubs\PushedAuthorizationRequestRepository;
use LeagueTests\Stubs\ScopeEntity;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function json_decode;
use function str_repeat;

/**
 * DPoP together with the other extensions.
 */
class DPoPIntegrationTest extends TestCase
{
    private const PAR_URI = 'https://auth.example.com/par';
    private const API_URI = 'https://api.example.com/files';

    private DPoPKey $key;

    protected function setUp(): void
    {
        $this->key = new DPoPKey();
    }

    private function createAuthorizationServer(): AuthorizationServer
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $client->setRedirectUri('https://client.example.com/cb');
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $clientRepository->method('validateClient')->willReturn(true);
        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturn(new ScopeEntity());

        $server = new AuthorizationServer(
            $clientRepository,
            $this->createMock(AccessTokenRepositoryInterface::class),
            $scopeRepository,
            'file://' . __DIR__ . '/../Stubs/private.key',
            str_repeat('a', 32)
        );
        $server->enableGrantType(new AuthCodeGrant(
            new InMemoryAuthCodeRepository(),
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new DateInterval('PT10M')
        ));
        $server->enablePushedAuthorizationRequests(new PushedAuthorizationRequestRepository());
        $server->enableDPoP(new DPoPProofValidator(new InMemoryDPoPProofRepository(), 'https://auth.example.com'));

        return $server;
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function push(AuthorizationServer $server, array $parameters, ?string $proof): AuthorizationRequest
    {
        $request = (new ServerRequest([], [], 'http://10.0.0.1/par', 'POST'))->withParsedBody([
            'response_type' => 'code',
            'client_id' => 'client',
            'redirect_uri' => 'https://client.example.com/cb',
            'code_challenge' => str_repeat('a', 43),
            ...$parameters,
        ]);
        $response = $server->respondToPushedAuthorizationRequest(
            $proof === null ? $request : $request->withHeader('DPoP', $proof),
            new Response()
        );
        $requestUri = json_decode((string) $response->getBody(), true)['request_uri'];

        $authorizationRequest = $server->validateAuthorizationRequest(
            (new ServerRequest())->withQueryParams(['client_id' => 'client', 'request_uri' => $requestUri, 'dpop_jkt' => 'x'])
        );
        self::assertInstanceOf(AuthorizationRequest::class, $authorizationRequest);

        return $authorizationRequest;
    }

    public function testPushedAuthorizationRequest(): void
    {
        $server = $this->createAuthorizationServer();
        $thumbprint = $this->key->getThumbprint();
        $proof = fn (): string => $this->key->createProof('POST', self::PAR_URI);

        self::assertNull($this->push($server, [], null)->getDPoPKeyThumbprint());
        self::assertSame($thumbprint, $this->push($server, ['dpop_jkt' => $thumbprint], null)->getDPoPKeyThumbprint());
        self::assertSame($thumbprint, $this->push($server, [], $proof())->getDPoPKeyThumbprint());
        self::assertSame($thumbprint, $this->push($server, ['dpop_jkt' => $thumbprint], $proof())->getDPoPKeyThumbprint());

        $other = (new DPoPKey())->getThumbprint();
        $failures = [
            ['invalid_request', ['dpop_jkt' => $other], $proof()],
            ['invalid_request', ['dpop_jkt' => [$thumbprint]], $proof()],
            ['invalid_request', ['dpop_jkt' => 'a'], null],
            ['invalid_dpop_proof', [], 'a'],
            ['invalid_dpop_proof', [], $this->key->createProof('POST', 'https://auth.example.com/token')],
        ];

        foreach ($failures as [$error, $parameters, $invalidProof]) {
            try {
                $this->push($server, $parameters, $invalidProof);
                self::fail('The request was accepted');
            } catch (OAuthServerException $exception) {
                self::assertSame($error, $exception->getErrorType());
                self::assertFalse($exception->hasRedirect());
            }
        }
    }

    public function testMetadata(): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer($this->createAuthorizationServer(), 'https://auth.example.com')
            ->setAuthorizationEndpoint('https://auth.example.com/authorize')
            ->setTokenEndpoint('https://auth.example.com/token')
            ->setPushedAuthorizationRequestEndpoint(self::PAR_URI);

        self::assertSame(['ES256'], $metadata->toArray()['dpop_signing_alg_values_supported']);
    }

    private function createResourceServer(bool $jwtProfile, ?BearerChallenge $challenge = null): ResourceServer
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $server = new ResourceServer(
            $repository,
            'file://' . __DIR__ . '/../Stubs/public.key',
            $jwtProfile ? new JwtProfileTokenValidator(
                $repository,
                'file://' . __DIR__ . '/../Stubs/public.key',
                'https://auth.example.com',
                'https://api.example.com'
            ) : null
        );
        $server->enableDPoP(new DPoPProofValidator(new InMemoryDPoPProofRepository(), 'https://api.example.com'));

        if ($challenge !== null) {
            $server->setBearerChallenge($challenge);
        }

        return $server;
    }

    private function createToken(bool $jwtProfile, bool $bound): string
    {
        if ($jwtProfile) {
            $token = new class () extends JwtProfileAccessTokenEntity implements DPoPBoundTokenInterface {
                use DPoPBoundTokenTrait;
            };
            $token->setIssuer('https://auth.example.com');
            $token->setDefaultAudience('https://api.example.com');
        } else {
            $token = new DPoPAccessTokenEntity();
        }

        $client = new ClientEntity();
        $client->setIdentifier('client');
        $token->setClient($client);
        $token->setIdentifier('token');
        $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $token->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $thumbprint = $this->key->getThumbprint();

        if ($bound && $thumbprint !== '') {
            $token->setDPoPKeyThumbprint($thumbprint);
        }

        return $token->toString();
    }

    private function createRequest(string $scheme, string $token): ServerRequestInterface
    {
        return (new ServerRequest([], [], self::API_URI, 'GET'))
            ->withHeader('Authorization', $scheme . ' ' . $token)
            ->withHeader('DPoP', $this->key->createResourceProof('GET', self::API_URI, $token));
    }

    private function getChallenge(ResourceServer $server, ServerRequestInterface $request): string
    {
        try {
            $server->validateAuthenticatedRequest($request);
        } catch (OAuthServerException $exception) {
            self::assertSame(401, $exception->getHttpStatusCode());

            return $exception->getHttpHeaders()['WWW-Authenticate'];
        }

        self::fail('The request was accepted');
    }

    public function testTokensAndChallenges(): void
    {
        $challenge = new BearerChallenge(realm: 'api');
        $error = 'error="invalid_token", error_description="The access token provided is expired, revoked, malformed, or '
            . 'invalid for other reasons."';

        foreach ([true, false] as $jwtProfile) {
            $server = $this->createResourceServer($jwtProfile, $challenge);
            $bound = $this->createToken($jwtProfile, true);
            $unbound = $this->createToken($jwtProfile, false);

            $request = $server->validateAuthenticatedRequest($this->createRequest('DPoP', $bound));
            self::assertSame($this->key->getThumbprint(), $request->getAttribute('oauth_dpop_jkt'));
            $server->validateAuthenticatedRequest($this->createRequest('Bearer', $unbound));

            self::assertSame(
                'Bearer realm="api", ' . $error . ', DPoP algs="ES256"',
                $this->getChallenge($server, $this->createRequest('Bearer', $bound))
            );
            self::assertSame(
                'Bearer realm="api", DPoP ' . $error . ', algs="ES256"',
                $this->getChallenge($server, $this->createRequest('DPoP', $unbound))
            );
            self::assertSame(
                'Bearer realm="api", DPoP ' . $error . ', algs="ES256"',
                $this->getChallenge($server, $this->createRequest('DPoP', 'a.b.c'))
            );
            self::assertSame(
                'DPoP ' . $error . ', algs="ES256"',
                $this->getChallenge($this->createResourceServer($jwtProfile), $this->createRequest('DPoP', 'a.b.c'))
            );
            self::assertSame(
                'Bearer realm="api", DPoP algs="ES256"',
                $this->getChallenge($server, new ServerRequest([], [], self::API_URI, 'GET'))
            );
        }
    }

    public function testStepUpAndScopeChallenges(): void
    {
        $server = $this->createResourceServer(false);
        $request = $server->validateAuthenticatedRequest($this->createRequest('DPoP', $this->createToken(false, true)));

        try {
            $server->requireAuthentication($request, ['mfa'], 60);
            self::fail('The request was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame(
                'DPoP error="insufficient_user_authentication", error_description="The authentication of the user does '
                . 'not meet the requirements of the protected resource.", algs="ES256", acr_values="mfa", max_age="60"',
                $exception->getHttpHeaders()['WWW-Authenticate']
            );
        }

        self::assertStringEndsWith(
            ', DPoP error="insufficient_scope", error_description="More", scope="write", algs="ES256"',
            $server->insufficientScope(['write'], 'More', request: $request)->getHttpHeaders()['WWW-Authenticate']
        );
    }

    public function testIntrospection(): void
    {
        foreach ([true, false] as $jwtProfile) {
            foreach ([true, false] as $bound) {
                $validator = new BearerTokenValidator($this->createMock(AccessTokenRepositoryInterface::class));
                $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

                // The authorization server looks the token up without a proof
                $token = $this->createToken($jwtProfile, $bound);
                self::assertNotSame('', $token);
                $claims = $validator->validateBearerToken(new ServerRequest(), $token);
                $response = new IntrospectionResponse();
                $response->setActive(true);
                $response->setTokenType('access_token');
                $response->setTokenData($claims);
                $members = json_decode((string) $response->generateHttpResponse(new Response())->getBody(), true);

                self::assertSame($bound ? 'DPoP' : 'Bearer', $members['token_type']);
                self::assertSame($bound ? ['jkt' => $this->key->getThumbprint()] : null, $members['cnf'] ?? null);
            }
        }
    }
}
