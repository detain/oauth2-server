<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\AuthorizationValidators;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Exception;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\DataSet;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\LooseValidAt;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\CryptTrait;
use League\OAuth2\Server\DPoP\DPoPTokenBinding;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\JwtKey;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;
use TypeError;

use function date_default_timezone_get;
use function in_array;
use function is_string;
use function preg_replace;
use function strtolower;
use function trim;

class BearerTokenValidator implements AuthorizationValidatorInterface, BearerTokenValidatorInterface
{
    use CryptTrait;

    protected CryptKeyInterface $publicKey;

    private Configuration $jwtConfiguration;

    /**
     * @var string[]
     */
    private array $resourceIdentifiers = [];

    /**
     * @var list<string>
     */
    private array $otherConfirmationMethods = [];

    public function __construct(private AccessTokenRepositoryInterface $accessTokenRepository, private ?DateInterval $jwtValidAtDateLeeway = null)
    {
    }

    /**
     * Only accept access tokens that are bound to this resource server, i.e.
     * to at least one of the given RFC 8707 resource identifiers. Tokens
     * without any resource are rejected too. Identifiers are compared as exact
     * strings, so list every form that clients may request.
     *
     * Without this call the resources of a token are not checked, only exposed
     * as the `oauth_resource_indicators` request attribute. Publishing the
     * identifier, e.g. in RFC 9728 metadata, does not make the server check it.
     *
     * @param string[] $resourceIdentifiers
     */
    public function setResourceIdentifiers(array $resourceIdentifiers): void
    {
        if ($resourceIdentifiers === [] || in_array('', $resourceIdentifiers, true)) {
            throw new InvalidArgumentException('At least one resource identifier is required, and none may be empty');
        }

        $this->resourceIdentifiers = $resourceIdentifiers;
    }

    /**
     * Set the public key
     */
    public function setPublicKey(CryptKeyInterface $key): void
    {
        $this->publicKey = $key;

        $this->initJwtConfiguration();
    }

    /**
     * Accept tokens that are bound to something other than a DPoP key. By default they are rejected, because nobody
     * would notice if the application did not check the binding.
     *
     * @param list<string> $methods The members of the `cnf` claim that the application checks itself, such as `x5t#S256`
     *                              for mutual TLS (RFC 8705)
     */
    public function setOtherConfirmationMethods(array $methods): void
    {
        $this->otherConfirmationMethods = $methods;
    }

    /**
     * Initialise the JWT configuration.
     */
    private function initJwtConfiguration(): void
    {
        $verificationKey = JwtKey::forVerification($this->publicKey);

        $this->jwtConfiguration = Configuration::forSymmetricSigner(
            $verificationKey->signer,
            InMemory::plainText('empty', 'empty')
        );

        $clock = new class () implements ClockInterface {
            public function now(): DateTimeImmutable
            {
                return new DateTimeImmutable('now', new DateTimeZone(date_default_timezone_get()));
            }
        };

        $this->jwtConfiguration = $this->jwtConfiguration->withValidationConstraints(
            new LooseValidAt($clock, $this->jwtValidAtDateLeeway),
            // Pins the algorithm of the key: a token with any other "alg" header, including "none", is rejected
            new SignedWith($verificationKey->signer, $verificationKey->key)
        );
    }

    /**
     * Configure the validated authorization request instance.
     */
    protected function withValidatedRequest(ServerRequestInterface $request, UnencryptedToken $token): ServerRequestInterface
    {
        return $request;
    }

    /**
     * Parse the JWT, verify its signature and validity period, and return it.
     *
     * @param non-empty-string $jwt
     *
     * @throws OAuthServerException
     */
    private function parseVerifiedToken(
        #[SensitiveParameter]
        string $jwt
    ): UnencryptedToken {
        try {
            // Attempt to parse the JWT
            $token = $this->jwtConfiguration->parser()->parse($jwt);
        } catch (Exception | TypeError $exception) {
            // lcobucci/jwt 5.6.0 raises a TypeError for a date claim that is not a scalar
            throw OAuthServerException::accessDenied($exception->getMessage(), null, $exception);
        }

        try {
            // Attempt to validate the JWT
            $constraints = $this->jwtConfiguration->validationConstraints();
            $this->jwtConfiguration->validator()->assert($token, ...$constraints);
        } catch (RequiredConstraintsViolated $exception) {
            throw OAuthServerException::accessDenied('Access token could not be verified', null, $exception);
        }

        if (!$token instanceof UnencryptedToken) {
            throw OAuthServerException::accessDenied('Access token is not an instance of UnencryptedToken');
        }

        return $token;
    }

    /**
     * {@inheritdoc}
     */
    public function validateBearerToken(
        ServerRequestInterface $request,
        #[SensitiveParameter]
        string $token
    ): array {
        // The authorization server looks up its own RFC 9068 tokens here, whose audience is not its concern. A
        // resource server has to check it, which takes JwtProfileTokenValidator.
        return $this->getValidatedClaims(
            $this->parseVerifiedToken($token),
            allowJwtProfile: $this->resourceIdentifiers === []
        )->all();
    }

    /**
     * {@inheritdoc}
     */
    public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
    {
        if ($request->hasHeader('authorization') === false) {
            throw OAuthServerException::accessDenied('Missing "Authorization" header');
        }

        $header = $request->getHeader('authorization');
        $jwt = trim((string) preg_replace('/^\s*Bearer\s/i', '', $header[0]));

        if ($jwt === '') {
            throw OAuthServerException::accessDenied('Missing "Bearer" token');
        }

        $token = $this->parseVerifiedToken($jwt);

        // The audience of an RFC 9068 token is a resource server, which would be reported as the client here
        $claims = $this->getValidatedClaims($token, allowJwtProfile: false);
        // The party that acts for the user (RFC 8693, section 4.1). Nested actors must not be used for access control.
        $request = $claims->has('act')
            ? $request->withAttribute('oauth_actor', $claims->get('act'))
            : $request->withoutAttribute('oauth_actor');

        // A token that is bound to a key must not be usable as a Bearer token, whether DPoP is enabled or not
        DPoPTokenBinding::check($request, $claims->get('cnf'), $this->otherConfirmationMethods);

        // Return the request with additional attributes. Only DPoPTokenValidator may say that there was a proof
        $request = $request
            ->withoutAttribute('oauth_dpop_jkt')
            ->withAttribute('oauth_access_token_id', $claims->get('jti'))
            ->withAttribute('oauth_client_id', $claims->get('aud')[0])
            ->withAttribute('oauth_user_id', $claims->get('sub'))
            ->withAttribute('oauth_scopes', $claims->get('scopes'))
            // Others set these. Never keep the values of another token
            ->withoutAttribute('oauth_audience')
            ->withoutAttribute('oauth_dpop_jkt');

        // RFC 8707: Attach resource indicators if present, and never keep those of something else
        $request = $claims->has('resource')
            ? $request->withAttribute('oauth_resource_indicators', (array) $claims->get('resource'))
            : $request->withoutAttribute('oauth_resource_indicators');

        // RFC 9470: set "oauth_acr" and "oauth_auth_time" if this token has them, and never keep those of something else
        $request = $request->withoutAttribute('oauth_acr')->withoutAttribute('oauth_auth_time');

        foreach (AuthenticationContext::fromClaims($claims->all())?->toClaims() ?? [] as $name => $value) {
            $request = $request->withAttribute('oauth_' . $name, $value);
        }

        return $this->withValidatedRequest($request, $token);
    }

    /**
     * Check that the JWT is an access token that is not revoked, and is meant for this resource server.
     *
     * @throws OAuthServerException
     */
    private function getValidatedClaims(UnencryptedToken $token, bool $allowJwtProfile): DataSet
    {
        $claims = $token->claims();
        $tokenId = $claims->get('jti');
        $type = $token->headers()->get('typ');
        $isJwtProfile = is_string($type) && in_array(strtolower($type), ['at+jwt', 'application/at+jwt'], true);

        if ($isJwtProfile && !$allowJwtProfile) {
            throw OAuthServerException::accessDenied('Access token must be validated with JwtProfileTokenValidator');
        }

        // Other JWTs may be signed with the same key, e.g. an OpenID Connect ID token. Access tokens in the default
        // format always have the "scopes" claim, even if it is empty.
        if (!is_string($tokenId) || (!$isJwtProfile && !$claims->has('scopes'))) {
            throw OAuthServerException::accessDenied('The token is not an access token');
        }

        // The first audience of a token in the default format is the client
        $clientId = ((array) $claims->get('aud'))[0] ?? null;

        if (!$isJwtProfile && (!is_string($clientId) || $clientId === '')) {
            throw OAuthServerException::accessDenied('Access token has no audience');
        }

        if ($this->accessTokenRepository->isAccessTokenRevoked($tokenId)) {
            throw OAuthServerException::accessDenied('Access token has been revoked');
        }

        if (
            $this->resourceIdentifiers !== []
            && !$this->isBoundToThisServer((array) $claims->get('resource', []))
        ) {
            throw OAuthServerException::accessDenied('Access token is not intended for this resource server');
        }

        return $claims;
    }

    /**
     * @param array<array-key, mixed> $resources
     */
    private function isBoundToThisServer(array $resources): bool
    {
        foreach ($resources as $resource) {
            if (in_array($resource, $this->resourceIdentifiers, true)) {
                return true;
            }
        }

        return false;
    }
}
