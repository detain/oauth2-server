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
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\Traits\DPoPBoundTokenTrait;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\PushedAuthorizationRequestGrantInterface;
use League\OAuth2\Server\Metadata\AuthorizationServerMetadata;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponse;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DPoPAccessTokenEntity;
use LeagueTests\Stubs\DPoPClientEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\InMemoryAuthCodeRepository;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use LeagueTests\Stubs\PushedAuthorizationRequestRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function json_decode;
use function parse_str;
use function parse_url;
use function str_repeat;

use const PHP_URL_QUERY;

/**
 * DPoP together with the other extensions.
 */
class DPoPIntegrationTest extends TestCase
{
    private const PAR_URI = 'https://auth.example.com/par';
    private const API_URI = 'https://api.example.com/files';

    private DPoPKey $key;

    private InMemoryDPoPProofRepository $proofRepository;

    private PushedAuthorizationRequestRepository $requestRepository;

    private bool $isIssuerConfigured = false;

    protected function setUp(): void
    {
        $this->key = new DPoPKey();
        $this->proofRepository = new InMemoryDPoPProofRepository();
        $this->requestRepository = new PushedAuthorizationRequestRepository();
    }

    private function createAuthorizationServer(
        bool $required = false,
        bool $authenticated = true,
        ClientEntity $client = new ClientEntity(),
        ?AccessTokenRepositoryInterface $accessTokenRepository = null
    ): AuthorizationServer {
        $client->setIdentifier('client');
        $client->setRedirectUri('https://client.example.com/cb');
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $clientRepository->method('validateClient')->willReturn($authenticated);
        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturn(new ScopeEntity());

        $server = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository ?? $this->createMock(AccessTokenRepositoryInterface::class),
            $scopeRepository,
            'file://' . __DIR__ . '/../Stubs/private.key',
            str_repeat('a', 32)
        );
        $server->enableGrantType(new AuthCodeGrant(
            new InMemoryAuthCodeRepository(),
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new DateInterval('PT10M')
        ));
        $server->enablePushedAuthorizationRequests($this->requestRepository);
        $server->enableDPoP(new DPoPProofValidator($this->proofRepository, 'https://auth.example.com'), $required);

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

    /**
     * @param array<string, mixed> $parameters
     */
    private function getPushError(AuthorizationServer $server, array $parameters, string $proof): string
    {
        $requests = $this->requestRepository->payloads;

        try {
            $this->push($server, $parameters, $proof);
        } catch (OAuthServerException $exception) {
            self::assertFalse($exception->hasRedirect());
            self::assertSame($requests, $this->requestRepository->payloads);

            return $exception->getErrorType();
        }

        self::fail('The request was accepted');
    }

    public function testPushedRequestUsesUpTheProofOnlyIfItIsValid(): void
    {
        $client = new ClientEntity();
        $client->setConfidential();
        $proof = $this->key->createProof('POST', self::PAR_URI);

        $unauthenticated = $this->createAuthorizationServer(authenticated: false, client: $client);
        self::assertSame('invalid_client', $this->getPushError($unauthenticated, ['client_secret' => 'a'], $proof));

        $server = $this->createAuthorizationServer(client: $client);
        $valid = ['client_secret' => 'a'];
        self::assertSame('invalid_request', $this->getPushError($server, $valid + ['code_challenge' => 'a'], $proof));
        self::assertSame('unsupported_response_type', $this->getPushError($server, $valid + ['response_type' => 'a'], $proof));
        self::assertSame([], $this->proofRepository->proofs);

        $this->push($server, $valid, $proof);
        self::assertSame('invalid_dpop_proof', $this->getPushError($server, $valid, $proof));
    }

    /**
     * It issues Bearer tokens, which is not what a client with a key expects.
     */
    public function testImplicitRequestWithKeyCannotBePushed(): void
    {
        $server = $this->createAuthorizationServer();
        $server->enableGrantType(new ImplicitGrant(new DateInterval('PT1H')));
        $parameters = ['response_type' => 'token'];

        self::assertSame('invalid_request', $this->getPushError($server, $parameters, $this->key->createProof('POST', self::PAR_URI)));
        self::assertSame([], $this->proofRepository->proofs);

        try {
            $this->push($server, $parameters + ['dpop_jkt' => $this->key->getThumbprint()], null);
            self::fail('The request was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame('This grant cannot issue DPoP-bound access tokens', $exception->getHint());
            self::assertFalse($exception->hasRedirect());
        }

        self::assertNull($this->push($server, $parameters, null)->getDPoPKeyThumbprint());
    }

    /**
     * @return GrantTypeInterface A grant that knows nothing about DPoP
     */
    private function createCustomGrant(ClientEntity $client): GrantTypeInterface
    {
        $client->setIdentifier('client');
        /** @var GrantTypeInterface&MockObject&PushedAuthorizationRequestGrantInterface $grant */
        $grant = $this->createMockForIntersectionOfInterfaces([
            GrantTypeInterface::class,
            PushedAuthorizationRequestGrantInterface::class,
        ]);
        $grant->method('getIdentifier')->willReturn('custom');
        $grant->method('canRespondToAuthorizationRequest')->willReturnCallback(
            static fn (ServerRequestInterface $request): bool => $request->getQueryParams()['response_type'] === 'custom'
        );
        $grant->method('authenticatePushedAuthorizationRequestClient')->willReturn($client);
        $grant->method('validateAuthorizationRequest')->willReturnCallback(static function () use ($client): AuthorizationRequest {
            $authorizationRequest = new AuthorizationRequest();
            $authorizationRequest->setGrantTypeId('custom');
            $authorizationRequest->setClient($client);
            $authorizationRequest->setUser(new UserEntity());

            return $authorizationRequest;
        });
        $grant->method('completeAuthorizationRequest')->willReturn(new RedirectResponse());

        return $grant;
    }

    public function testPushedRequestForGrantWithoutSupport(): void
    {
        $custom = ['response_type' => 'custom'];

        foreach (
            [
                // It loses the key, the client has to use DPoP, or everybody has to
                [new ClientEntity(), false, $this->key->createProof('POST', self::PAR_URI)],
                [new DPoPClientEntity(), false, null],
                [new ClientEntity(), true, null],
            ] as [$client, $required, $proof]
        ) {
            $server = $this->createAuthorizationServer($required, client: $client);
            $server->enableGrantType($this->createCustomGrant($client));

            try {
                $this->push($server, $custom, $proof);
                self::fail('The request was accepted');
            } catch (LogicException) {
                self::assertSame([], $this->requestRepository->payloads);
                self::assertSame([], $this->proofRepository->proofs);
            }
        }

        // The grant does not get in the way of requests that are not for it
        $server = $this->createAuthorizationServer(true);
        $server->enableGrantType($this->createCustomGrant(new ClientEntity()));
        $this->push($server, [], null);
        self::assertCount(1, $this->requestRepository->payloads);
    }

    /**
     * The application can correct its mistake and complete the request again.
     */
    public function testRequestUriIsNotUsedUpWithoutSupport(): void
    {
        $server = $this->createAuthorizationServer();
        $server->enableGrantType($this->createCustomGrant(new ClientEntity()));
        $authorizationRequest = $this->push($server, ['response_type' => 'custom'], null);
        $requests = $this->requestRepository->payloads;
        $withKey = clone $authorizationRequest;
        $withKey->setDPoPKeyThumbprint(str_repeat('a', 43));

        foreach ([[false, $withKey], [true, $authorizationRequest]] as [$required, $unsupported]) {
            $server->enableDPoP(new DPoPProofValidator($this->proofRepository, 'https://auth.example.com'), $required);

            try {
                $server->completeAuthorizationRequest($unsupported, new Response());
                self::fail('The request was completed');
            } catch (LogicException) {
                self::assertSame($requests, $this->requestRepository->payloads);
            }
        }
    }

    /**
     * The client can repeat the request with the same code and proof once the mistake is corrected.
     */
    public function testTokenThatCannotBeIssuedDoesNotUseUpTheProof(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturnCallback(
            function (ClientEntity $client): AccessTokenEntityInterface {
                $token = self::createBoundJwtProfileToken();
                $token->setClient($client);

                if ($this->isIssuerConfigured) {
                    $token->setIssuer('https://auth.example.com');
                    $token->setDefaultAudience('https://api.example.com');
                }

                return $token;
            }
        );
        $server = $this->createAuthorizationServer(accessTokenRepository: $accessTokenRepository);
        $user = new UserEntity();
        $user->setIdentifier('user');
        $authorizationRequest = $this->push($server, [], null);
        $authorizationRequest->setUser($user);
        $authorizationRequest->setAuthorizationApproved(true);
        $location = $server->completeAuthorizationRequest($authorizationRequest, new Response())->getHeaderLine('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);

        $request = (new ServerRequest([], [], 'http://10.0.0.1/token', 'POST'))->withParsedBody([
            'grant_type' => 'authorization_code',
            'client_id' => 'client',
            'redirect_uri' => 'https://client.example.com/cb',
            'code' => $parameters['code'],
            'code_verifier' => str_repeat('a', 43),
        ])->withHeader('DPoP', $this->key->createProof('POST', 'https://auth.example.com/token'));

        try {
            $server->respondToAccessTokenRequest($request, new Response());
            self::fail('The token was issued');
        } catch (LogicException) {
            self::assertSame([], $this->proofRepository->proofs);
        }

        $this->isIssuerConfigured = true;
        $response = $server->respondToAccessTokenRequest($request, new Response());
        self::assertSame('DPoP', json_decode((string) $response->getBody(), true)['token_type']);
        self::assertNotSame([], $this->proofRepository->proofs);
    }

    private static function createBoundJwtProfileToken(): JwtProfileAccessTokenEntity&DPoPBoundTokenInterface
    {
        return new class () extends JwtProfileAccessTokenEntity implements DPoPBoundTokenInterface {
            use DPoPBoundTokenTrait;
        };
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
            $token = self::createBoundJwtProfileToken();
            $token->setIssuer('https://auth.example.com');
            $token->setDefaultAudience('https://api.example.com');
        } else {
            $token = new DPoPAccessTokenEntity();
        }

        $thumbprint = $this->key->getThumbprint();

        if ($bound && $thumbprint !== '') {
            $token->setDPoPKeyThumbprint($thumbprint);
        }

        return self::sign($token);
    }

    private static function sign(AccessTokenEntityInterface $token): string
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $token->setClient($client);
        $token->setIdentifier('token');
        $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $token->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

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

    public function testJwtProfileTokenValidatorRejectsOtherConfirmationMethods(): void
    {
        $token = new JwtProfileAccessTokenEntity();
        $token->extraClaims = ['cnf' => ['x5t#S256' => 'a']];
        $token->setIssuer('https://auth.example.com');
        $token->setDefaultAudience('https://api.example.com');
        $request = $this->createRequest('Bearer', self::sign($token))->withAttribute('oauth_dpop_jkt', 'stale');
        $validator = new JwtProfileTokenValidator(
            $this->createMock(AccessTokenRepositoryInterface::class),
            'file://' . __DIR__ . '/../Stubs/public.key',
            'https://auth.example.com',
            'https://api.example.com'
        );

        try {
            $validator->validateAuthorization($request);
            self::fail('The token was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame('Access token is bound in a way that is not supported', $exception->getHint());
        }

        $validator->setOtherConfirmationMethods(['x5t#S256']);
        self::assertArrayNotHasKey('oauth_dpop_jkt', $validator->validateAuthorization($request)->getAttributes());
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
