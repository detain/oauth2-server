<?php

/**
 * OAuth 2.0 Abstract grant.
 *
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Grant;

use Closure;
use DateInterval;
use DateTimeImmutable;
use DomainException;
use Error;
use Exception;
use League\OAuth2\Server\AbstractHandler;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\SelfCheckingAccessTokenInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\RedirectUriValidators\RedirectUriValidator;
use League\OAuth2\Server\RedirectUriValidators\RedirectUriValidatorInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenPolicyInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenResourcesEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\DeviceCodeResponse;
use League\OAuth2\Server\ResponseTypes\GrantedResourcesAwareInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use League\OAuth2\Server\UrlEncodedBody;
use League\Uri\Exceptions\SyntaxError;
use League\Uri\Uri;
use LogicException;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ServerRequestInterface;
use TypeError;

use function array_diff;
use function array_filter;
use function array_is_list;
use function array_key_exists;
use function array_map;
use function array_unique;
use function array_values;
use function bin2hex;
use function count;
use function explode;
use function get_debug_type;
use function in_array;
use function is_array;
use function is_string;
use function preg_match;
use function random_bytes;
use function str_contains;
use function strlen;
use function trim;
use function urldecode;

/**
 * Abstract grant class.
 */
abstract class AbstractGrant extends AbstractHandler implements GrantTypeInterface, DPoPGrantTypeInterface
{
    use DPoPGrantTrait;

    protected const SCOPE_DELIMITER_STRING = ' ';

    /**
     * The `scope-token` of RFC 6749, section 3.3.
     */
    private const SCOPE_TOKEN_PATTERN = '/^[\x21\x23-\x5B\x5D-\x7E]+$/D';

    protected const MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS = 10;

    /**
     * The length of an authorization code or refresh token, which is twice that of its payload. Anyone can send one, and
     * finding out that it is invalid takes almost half a second of CPU time per megabyte.
     */
    protected const MAX_ENCRYPTED_LENGTH = 2097152;

    /**
     * Repeated parameters are read from the raw request, where the max_input_vars setting of PHP does not apply.
     */
    protected const MAX_RESOURCE_INDICATORS = 50;

    protected const MAX_RESOURCE_INDICATOR_LENGTH = 8000;

    /**
     * The size of the query or body that repeated parameters are read from. Splitting needs many times as much memory.
     */
    protected const MAX_URL_ENCODED_BYTES = 262144;

    protected const MAX_SCOPE_LENGTH = 65536;

    protected ScopeRepositoryInterface $scopeRepository;

    protected AuthCodeRepositoryInterface $authCodeRepository;

    protected UserRepositoryInterface $userRepository;

    protected DateInterval $refreshTokenTTL;

    protected CryptKeyInterface $privateKey;

    protected string $defaultScope;

    protected bool $revokeRefreshTokens = true;

    private bool $resourceRequired = false;

    private ?ClockInterface $clock = null;

    /**
     * The next access token, and the client, user and scopes it was created for. See {@see issueNewAccessToken()}
     *
     * @var array{AccessTokenEntityInterface, array{ClientEntityInterface, string|null, ScopeEntityInterface[]}}|null
     */
    private ?array $newAccessToken = null;

    /**
     * The context for the access token that is being issued, see {@see issueWithAuthenticationContext()}
     */
    private ?AuthenticationContext $issuedAuthenticationContext = null;

    /**
     * The RFC 8707 resources of the access token that is being issued.
     *
     * @var list<non-empty-string>
     */
    private array $accessTokenResources = [];

    /**
     * The scopes of the refresh token that is being issued, see {@see issueRefreshTokenWithScopes()}
     *
     * @var string[]|null
     */
    private ?array $refreshTokenScopes = null;

    public function setScopeRepository(ScopeRepositoryInterface $scopeRepository): void
    {
        $this->scopeRepository = $scopeRepository;
    }

    public function setAuthCodeRepository(AuthCodeRepositoryInterface $authCodeRepository): void
    {
        $this->authCodeRepository = $authCodeRepository;
    }

    public function setUserRepository(UserRepositoryInterface $userRepository): void
    {
        $this->userRepository = $userRepository;
    }

    /**
     * {@inheritdoc}
     */
    public function setRefreshTokenTTL(DateInterval $refreshTokenTTL): void
    {
        $this->refreshTokenTTL = $refreshTokenTTL;
    }

    /**
     * Set the private key
     */
    public function setPrivateKey(CryptKeyInterface $privateKey): void
    {
        $this->privateKey = $privateKey;
    }

    public function setDefaultScope(string $scope): void
    {
        $this->defaultScope = $scope;
    }

    public function revokeRefreshTokens(bool $willRevoke): void
    {
        $this->revokeRefreshTokens = $willRevoke;
    }

    /**
     * Never issue an access token without an RFC 8707 resource, which every resource server would have to accept.
     *
     * A request that names none is refused with `invalid_target`, unless a listener for
     * {@see RequestAccessTokenResourcesEvent} adds a default. So are codes and refresh tokens that were issued without a
     * resource. This takes precedence over {@see RequestAccessTokenResourcesEvent::removeRestriction()} and
     * {@see \League\OAuth2\Server\TokenExchange\TokenExchangeApproval::withoutResourceRestriction()}.
     */
    public function requireResource(): void
    {
        $this->resourceRequired = true;
    }

    /**
     * Set the clock used to calculate token expiry times.
     *
     * Injecting a PSR-20 clock makes expiry behaviour testable (for example
     * with a fixed or mocked clock). When no clock is set, the current
     * system time is used, preserving the previous behaviour.
     */
    public function setClock(ClockInterface $clock): void
    {
        $this->clock = $clock;
    }

    protected function now(): DateTimeImmutable
    {
        return $this->clock?->now() ?? new DateTimeImmutable();
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException Also if this is an authorization code that lost its DPoP binding
     */
    protected function encrypt(string $unencryptedData): string
    {
        $this->assertCodeIsBound($unencryptedData);

        return parent::encrypt($unencryptedData);
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException
     * @throws OAuthServerException If this is a code or refresh token that is bound to another DPoP key
     */
    protected function decrypt(string $encryptedData): string
    {
        $data = parent::decrypt($encryptedData);
        $this->assertPayloadIsNotBoundToAnotherKey($data);

        return $data;
    }

    /**
     * {@inheritdoc}
     */
    protected function getClientEntityOrFail(string $clientId, ServerRequestInterface $request): ClientEntityInterface
    {
        $client = parent::getClientEntityOrFail($clientId, $request);

        if ($this->supportsGrantType($client, $this->getIdentifier()) === false) {
            throw OAuthServerException::unauthorizedClient();
        }

        return $client;
    }

    /**
     * Returns true if the given client is authorized to use the given grant type.
     */
    protected function supportsGrantType(ClientEntityInterface $client, string $grantType): bool
    {
        return method_exists($client, 'supportsGrantType') === false
            || $client->supportsGrantType($grantType) === true;
    }

    /**
     * Validate redirectUri from the request. If a redirect URI is provided
     * ensure it matches what is pre-registered
     *
     * @throws OAuthServerException
     */
    protected function validateRedirectUri(
        string $redirectUri,
        ClientEntityInterface $client,
        ServerRequestInterface $request
    ): void {
        $validator = $this->createRedirectUriValidator($client);

        if (!$validator->validateRedirectUri($redirectUri)) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));
            throw OAuthServerException::invalidClient($request);
        }
    }

    /**
     * Create the validator for the redirect URIs of a client.
     */
    protected function createRedirectUriValidator(ClientEntityInterface $client): RedirectUriValidatorInterface
    {
        return new RedirectUriValidator($client->getRedirectUri());
    }

    /**
     * Validate scopes in the request.
     *
     * @param null|string|array<array-key, mixed> $scopes
     *
     * @throws OAuthServerException
     *
     * @return ScopeEntityInterface[]
     */
    public function validateScopes(string|array|null $scopes, ?string $redirectUri = null): array
    {
        if ($scopes === null) {
            $scopes = [];
        } elseif (is_string($scopes)) {
            $scopes = $this->convertScopesQueryStringToArray($scopes);
        }

        $validScopes = [];

        foreach ($scopes as $scopeItem) {
            if (is_string($scopeItem) === false) {
                throw OAuthServerException::invalidScope(get_debug_type($scopeItem), $redirectUri);
            }

            // Do not leave this to the repository: a database may find "read" when it is asked for "réad"
            if (preg_match(self::SCOPE_TOKEN_PATTERN, $scopeItem) !== 1) {
                throw OAuthServerException::invalidScope($scopeItem, $redirectUri);
            }

            $scope = $this->scopeRepository->getScopeEntityByIdentifier($scopeItem);

            if ($scope instanceof ScopeEntityInterface === false) {
                throw OAuthServerException::invalidScope($scopeItem, $redirectUri);
            }

            $validScopes[] = $scope;
        }

        return $validScopes;
    }

    /**
     * Converts a scopes query string to an array to easily iterate for validation.
     *
     * @throws OAuthServerException
     *
     * @return string[]
     */
    private function convertScopesQueryStringToArray(string $scopes): array
    {
        // Splitting a string needs many times its size in memory
        if (strlen($scopes) > self::MAX_SCOPE_LENGTH) {
            throw OAuthServerException::invalidRequest('scope', 'The `scope` parameter is too long');
        }

        // Every scope is looked up in the repository, so a repeated one must not count twice
        return array_unique(
            array_filter(explode(self::SCOPE_DELIMITER_STRING, trim($scopes)), static fn ($scope) => $scope !== '')
        );
    }

    /**
     * The parameters that a request for this grant may have more than once. AuthorizationServer refuses all others that are
     * repeated, as RFC 6749 requires.
     *
     * @return list<string>
     */
    public function getRepeatableParameters(): array
    {
        return ['resource'];
    }

    /**
     * The RFC 8707 resources requested with a token request (section 2.2).
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    protected function getRequestedResources(ServerRequestInterface $request): array
    {
        return $this->parseResourceIndicators($this->getRawRequestParameter('resource', $request));
    }

    /**
     * Narrow the resources of an existing grant (authorization code or refresh
     * token) to the ones requested with the token request, RFC 8707 section 2.2.
     *
     * Omitting `resource` means the full granted set. A resource outside that
     * set is rejected, and so is any resource when the grant has none: the
     * resource owner never approved it. Values are compared as exact strings
     * (RFC 3986 section 6.2.1), without any normalization.
     *
     * @param list<non-empty-string> $granted
     * @param list<non-empty-string> $requested
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    protected function narrowResources(array $granted, array $requested): array
    {
        if (array_diff($requested, $granted) !== []) {
            throw OAuthServerException::invalidTarget('Requested resource exceeds the originally granted resources');
        }

        return $requested === [] ? $granted : $requested;
    }

    /**
     * Let the application apply its policy to the resources, through
     * {@see RequestAccessTokenResourcesEvent}.
     *
     * Must be called before anything is issued or revoked, so that a denied
     * request has no side effects.
     *
     * @param ScopeEntityInterface[] $scopes
     * @param list<non-empty-string> $resources
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    protected function resolveResources(
        ServerRequestInterface $request,
        ClientEntityInterface $client,
        ?string $userIdentifier,
        array $scopes,
        array $resources,
        string $eventName = RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING,
        ?string $redirectUri = null
    ): array {
        $event = new RequestAccessTokenResourcesEvent($eventName, $request, $client, $userIdentifier, $scopes, $resources);
        $this->getEmitter()->emit($event);

        if ($event->isRequestDenied()) {
            throw OAuthServerException::invalidTarget($event->getDenyReason(), $redirectUri);
        }

        $resolved = $this->normalizeResources($event->getResources())
            ?? throw new LogicException('The resources set by an event listener must be non-empty strings');

        // An empty list means "unrestricted". A listener that filtered out every resource did not mean that.
        if ($resolved === [] && $resources !== [] && !$event->isRestrictionRemoved()) {
            throw OAuthServerException::invalidTarget('None of the requested resources is allowed', $redirectUri);
        }

        if ($resolved === [] && $this->resourceRequired) {
            throw OAuthServerException::invalidTarget('A `resource` is required', $redirectUri);
        }

        // Find out now, before the user is asked for consent and before a code or refresh token is used up
        if ($resolved !== []) {
            $this->requireResourceSupport($this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier));
        }

        return $resolved;
    }

    /**
     * Check a list of resources that did not come straight from the request,
     * e.g. from the payload of an authorization code or refresh token.
     *
     * @return list<non-empty-string>|null Null if malformed. Callers must fail then: dropping the
     *                                     malformed entries would widen the grant.
     */
    protected function normalizeResources(mixed $resources): ?array
    {
        if (!is_array($resources) || !array_is_list($resources)) {
            return null;
        }

        $normalized = [];

        foreach ($resources as $resource) {
            if (!is_string($resource) || $resource === '') {
                return null;
            }

            $normalized[] = $resource;
        }

        return $normalized;
    }

    /**
     * Hand the full set of granted resources to the response type, which
     * stores it in the refresh token. This is not the set of the access token:
     * narrowing that one leaves the underlying grant as it was.
     *
     * @param list<non-empty-string> $resources
     *
     * @throws LogicException When the response type cannot store the resources, because the refresh
     *                        token would then silently lose the restriction.
     */
    protected function setGrantedResources(ResponseTypeInterface $responseType, array $resources): void
    {
        if ($responseType instanceof GrantedResourcesAwareInterface) {
            $responseType->setGrantedResources($resources);

            return;
        }

        if ($resources !== []) {
            throw new LogicException(
                'The response type must implement '
                . GrantedResourcesAwareInterface::class
                . ' to support RFC 8707 resource indicators.'
            );
        }
    }

    /**
     * Issue an access token that is bound to the given RFC 8707 resources.
     * Without resources this is {@see issueAccessToken()}. If the access token
     * entity cannot carry the resources, this fails before a token is stored.
     *
     * An override of issueAccessToken() must call the parent, or set the
     * resources itself. Otherwise this throws an exception, but only after the
     * override stored its token and, on refresh, the old tokens were revoked.
     *
     * @param ScopeEntityInterface[] $scopes
     * @param list<non-empty-string> $resources
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     * @throws LogicException
     */
    protected function issueResourceRestrictedAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes,
        array $resources
    ): AccessTokenEntityInterface {
        // An override of issueAccessToken() has to be called for these tokens too
        $this->accessTokenResources = $resources;

        try {
            $accessToken = $this->issueAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes);
        } finally {
            $this->accessTokenResources = [];
        }

        if ($resources !== []) {
            $issued = $accessToken instanceof ResourceRestrictedTokenInterface ? $accessToken->getResources() : [];

            if ($issued === [] || array_diff($issued, $resources) !== []) {
                throw new LogicException('An override of issueAccessToken() must keep the resources of the access token');
            }
        }

        return $accessToken;
    }

    /**
     * @throws LogicException When the access token entity cannot carry RFC 8707 resources
     */
    private function requireResourceSupport(AccessTokenEntityInterface $accessToken): ResourceRestrictedTokenInterface
    {
        return $accessToken instanceof ResourceRestrictedTokenInterface ? $accessToken : throw new LogicException(
            'The access token entity must implement '
            . ResourceRestrictedTokenInterface::class
            . ' to support RFC 8707 resource indicators.'
        );
    }

    /**
     * Parse and validate the values of the repeatable RFC 8707 `resource`
     * parameter.
     *
     * @param string|array<array-key, mixed>|null $raw Value as returned by {@see getRawRequestParameter()}
     *                                                 or {@see getRawQueryStringParameter()}.
     *
     * @throws OAuthServerException When any entry is not a valid resource indicator.
     *
     * @return list<non-empty-string> The unique resource indicators (empty if none provided).
     */
    protected function parseResourceIndicators(string|array|null $raw, ?string $redirectUri = null): array
    {
        if ($raw === null || $raw === '') {
            return [];
        }

        if (is_array($raw) && count($raw) > static::MAX_RESOURCE_INDICATORS) {
            throw OAuthServerException::invalidTarget('Too many resource indicators', $redirectUri);
        }

        $resources = [];

        foreach ((array) $raw as $value) {
            $resource = $this->validateResourceIndicator($value, $redirectUri);

            if (!in_array($resource, $resources, true)) {
                $resources[] = $resource;
            }
        }

        return $resources;
    }

    /**
     * Validate a single `resource` value: an absolute URI without a fragment
     * component (RFC 8707 section 2). The value is never normalized, because
     * resources are compared as exact strings later on.
     *
     * @throws OAuthServerException
     *
     * @return non-empty-string
     */
    private function validateResourceIndicator(mixed $value, ?string $redirectUri): string
    {
        if (!is_string($value)) {
            throw OAuthServerException::invalidTarget('Resource indicator must be a string', $redirectUri);
        }

        if ($value === '') {
            throw OAuthServerException::invalidTarget('Resource indicator must not be empty', $redirectUri);
        }

        // "https://example.com/#" has a fragment component too, an empty one (RFC 3986 section 3.5)
        if (str_contains($value, '#')) {
            throw OAuthServerException::invalidTarget(
                'Resource indicator must not contain a fragment component',
                $redirectUri
            );
        }

        if (strlen($value) > static::MAX_RESOURCE_INDICATOR_LENGTH) {
            throw OAuthServerException::invalidTarget('Resource indicator is too long', $redirectUri);
        }

        if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $value) !== 1) {
            throw OAuthServerException::invalidTarget('Resource indicator must be an absolute URI', $redirectUri);
        }

        // League\Uri percent-encodes characters that are not allowed in a URI instead of rejecting them. Brackets are
        // only allowed around an IP address in the authority, which League\Uri checks.
        if (
            preg_match(
                '/^[a-z0-9+.-]++:(?:\/\/(?:[a-z0-9\-._~:\[\]@!$&\'()*+,;=]|%[0-9a-f]{2})*+)?+'
                . '(?:[a-z0-9\-._~:\/?@!$&\'()*+,;=]|%[0-9a-f]{2})*+$/iD',
                $value
            ) !== 1
        ) {
            throw OAuthServerException::invalidTarget('Resource indicator must be a valid URI', $redirectUri);
        }

        try {
            $uri = Uri::new($value);
        } catch (SyntaxError) {
            throw OAuthServerException::invalidTarget('Resource indicator must be a valid URI', $redirectUri);
        }

        // Not an RFC 8707 rule: credentials in the URI would end up in tokens and logs
        if ($uri->getUserInfo() !== null) {
            throw OAuthServerException::invalidTarget(
                'Resource indicator must not contain a userinfo component',
                $redirectUri
            );
        }

        return $value;
    }

    /**
     * Retrieve a request parameter that may be repeated, such as the RFC 8707
     * `resource` parameter, without coercing it to a string.
     *
     * PHP keeps only the last value of `name=a&name=b`. If the raw body is
     * still readable all values are returned, otherwise only the last one.
     *
     * @throws OAuthServerException When the value is neither null, string, nor array, or the body is too large.
     *
     * @return string|array<array-key, mixed>|null
     */
    protected function getRawRequestParameter(string $parameter, ServerRequestInterface $request): string|array|null
    {
        $value = $this->extractRawParameterValue((array) $request->getParsedBody(), $parameter);

        return is_string($value)
            ? $this->restoreRepeatedValues($parameter, $value, UrlEncodedBody::read($request, static::MAX_URL_ENCODED_BYTES))
            : $value;
    }

    /**
     * Retrieve a query string parameter that may be repeated. See
     * {@see getRawRequestParameter()}; the raw query is taken from the URI.
     *
     * @throws OAuthServerException When the value is neither null, string, nor array, or the query is too large.
     *
     * @return string|array<array-key, mixed>|null
     */
    protected function getRawQueryStringParameter(string $parameter, ServerRequestInterface $request): string|array|null
    {
        $value = $this->extractRawParameterValue($request->getQueryParams(), $parameter);

        return is_string($value)
            ? $this->restoreRepeatedValues($parameter, $value, $request->getUri()->getQuery())
            : $value;
    }

    /**
     * @param array<array-key, mixed> $source
     *
     * @throws OAuthServerException When the value is neither null, string, nor array.
     *
     * @return string|array<array-key, mixed>|null
     */
    private function extractRawParameterValue(array $source, string $parameter): string|array|null
    {
        $value = $source[$parameter] ?? null;

        if ($value === null || is_string($value) || is_array($value)) {
            return $value;
        }

        throw OAuthServerException::invalidRequest($parameter);
    }

    /**
     * Find the values of `name=a&name=b` that PHP dropped.
     *
     * The raw string is only trusted when its last value is the parsed one.
     * Otherwise the parsed parameters were replaced, e.g. by a middleware, and
     * take precedence.
     *
     * @throws OAuthServerException If the raw string is too large. Without it the client would not get what it asked for
     *
     * @return string|list<string>
     */
    private function restoreRepeatedValues(string $parameter, string $parsedValue, string $encoded): string|array
    {
        if (strlen($encoded) > static::MAX_URL_ENCODED_BYTES) {
            throw new OAuthServerException('The request is too large.', 3, 'invalid_request', 413);
        }

        $values = [];

        foreach (explode('&', $encoded) as $pair) {
            [$name, $value] = explode('=', $pair, 2) + [1 => ''];

            if (urldecode($name) === $parameter) {
                $values[] = urldecode($value);
            }
        }

        if (count($values) < 2 || $values[count($values) - 1] !== $parsedValue) {
            return $parsedValue;
        }

        // Parameters without a value are treated as omitted (RFC 6749 section 3.2)
        return array_values(array_filter($values, static fn (string $value): bool => $value !== ''));
    }

    /**
     * Create the next access token before anything is used up or revoked for it.
     * If it implements {@see SelfCheckingAccessTokenInterface}, this fails when
     * it cannot be issued. Pass it to {@see issueNewAccessToken()}.
     *
     * @param ScopeEntityInterface[] $scopes
     * @param list<non-empty-string> $resources
     *
     * @throws OAuthServerException
     * @throws LogicException       If the access token cannot be issued
     */
    protected function createCheckedAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes,
        array $resources = [],
        ?AuthenticationContext $authenticationContext = null
    ): AccessTokenEntityInterface {
        $accessToken = $this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier);

        if ($accessToken instanceof SelfCheckingAccessTokenInterface) {
            // A copy, because prepareAccessToken() will change the token when it is issued
            $copy = clone $accessToken;
            $this->configureAccessToken($copy, $accessTokenTTL, $client, $resources, $authenticationContext);
            $copy->setIdentifier($this->generateUniqueIdentifier());
            $copy->assertCanBeIssued();
        }

        return $accessToken;
    }

    /**
     * Set everything but the identifier on a new access token.
     *
     * @param list<non-empty-string> $resources
     *
     * @throws OAuthServerException
     * @throws LogicException When the access token entity does not support something that it needs
     */
    private function configureAccessToken(
        AccessTokenEntityInterface $accessToken,
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        array $resources,
        ?AuthenticationContext $authenticationContext
    ): void {
        $accessToken->setExpiryDateTime($this->now()->add($accessTokenTTL));
        $accessToken->setPrivateKey($this->privateKey);
        $this->bindAccessToken($accessToken, $client);
        $this->prepareAccessToken($accessToken);

        if ($resources !== []) {
            $this->requireResourceSupport($accessToken)->setResources($resources);
        }

        if ($authenticationContext !== null) {
            $this->requireAuthenticationContextSupport($accessToken)->setAuthenticationContext($authenticationContext);
        }
    }

    /**
     * Issue an access token that was created with {@see createCheckedAccessToken()}
     * for the same client, user and scopes.
     *
     * issueAccessToken() may be overridden, so it cannot get another parameter.
     *
     * @param ScopeEntityInterface[] $scopes
     * @param list<non-empty-string> $resources
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueNewAccessToken(
        AccessTokenEntityInterface $newAccessToken,
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes,
        array $resources = []
    ): AccessTokenEntityInterface {
        $this->newAccessToken = [$newAccessToken, [$client, $userIdentifier, $scopes]];

        try {
            return $this->issueResourceRestrictedAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes, $resources);
        } finally {
            $this->newAccessToken = null;
        }
    }

    /**
     * Issue an access token.
     *
     * @param ScopeEntityInterface[] $scopes
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes = []
    ): AccessTokenEntityInterface {
        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;

        // Read this before the application is called, which may let another request run if the grant is shared
        $resources = $this->accessTokenResources;
        [$accessToken, $createdFor] = $this->newAccessToken ?? [null, null];
        $this->newAccessToken = null;

        // An override may have changed the arguments
        if ($accessToken === null || $createdFor !== [$client, $userIdentifier, $scopes]) {
            $accessToken = $this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier);
        }

        $this->configureAccessToken($accessToken, $accessTokenTTL, $client, $resources, $this->issuedAuthenticationContext);

        // A grant that does not call resolveResources() gets here without a resource
        if ($this->resourceRequired && $this->requireResourceSupport($accessToken)->getResources() === []) {
            throw new LogicException('The access token must be restricted to a resource');
        }

        $this->claimDPoPProof();

        while ($maxGenerationAttempts-- > 0) {
            $accessToken->setIdentifier($this->generateUniqueIdentifier());

            if ($accessToken instanceof SelfCheckingAccessTokenInterface) {
                $accessToken->assertCanBeIssued();
            }

            try {
                $this->accessTokenRepository->persistNewAccessToken($accessToken);

                return $accessToken;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        // This should never be hit. It is here to work around a PHPStan false error
        return $accessToken;
    }

    /**
     * Issue an access token that tells how and when the user authenticated
     * (RFC 9470, section 6).
     *
     * issueAccessToken() may be overridden, so it cannot get another parameter.
     *
     * @param Closure(): AccessTokenEntityInterface $issue Calls {@see issueAccessToken()}
     *
     * @throws LogicException When the access token entity cannot carry the context, or the token has another one
     */
    protected function issueWithAuthenticationContext(?AuthenticationContext $context, Closure $issue): AccessTokenEntityInterface
    {
        $this->issuedAuthenticationContext = $context;

        try {
            $accessToken = $issue();
        } finally {
            $this->issuedAuthenticationContext = null;
        }

        $issuedContext = $context !== null || $accessToken instanceof AuthenticationContextAwareInterface
            ? $this->requireAuthenticationContextSupport($accessToken)->getAuthenticationContext()
            : null;

        // A context that was not expected is an error too, because it might belong to another user
        if (($issuedContext?->toClaims() ?? []) !== ($context?->toClaims() ?? [])) {
            throw new LogicException(
                'The access token does not have the authentication context of this request. An override of'
                . ' issueAccessToken() must keep the authentication context, and nothing else may set one'
            );
        }

        return $accessToken;
    }

    /**
     * Find out if the access token entity can carry an authentication context,
     * before something is done that cannot be undone.
     *
     * @param ScopeEntityInterface[] $scopes
     *
     * @throws LogicException
     */
    protected function assertAuthenticationContextSupport(ClientEntityInterface $client, array $scopes, ?string $userIdentifier): void
    {
        $this->requireAuthenticationContextSupport(
            $this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier)
        );
    }

    private function requireAuthenticationContextSupport(AccessTokenEntityInterface $accessToken): AuthenticationContextAwareInterface
    {
        return $accessToken instanceof AuthenticationContextAwareInterface ? $accessToken : throw new LogicException(
            'The access token entity must implement ' . AuthenticationContextAwareInterface::class
            . ' to support RFC 9470 step up authentication.'
        );
    }

    /**
     * Change a new access token before it is persisted. Does nothing by default.
     *
     * @throws OAuthServerException
     */
    protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
    {
    }

    /**
     * Issue an auth code.
     *
     * @param non-empty-string       $userIdentifier
     * @param ScopeEntityInterface[] $scopes
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueAuthCode(
        DateInterval $authCodeTTL,
        ClientEntityInterface $client,
        string $userIdentifier,
        ?string $redirectUri,
        array $scopes = []
    ): AuthCodeEntityInterface {
        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;

        $authCode = $this->authCodeRepository->getNewAuthCode();
        $authCode->setExpiryDateTime($this->now()->add($authCodeTTL));
        $authCode->setClient($client);
        $authCode->setUserIdentifier($userIdentifier);

        if ($redirectUri !== null) {
            $authCode->setRedirectUri($redirectUri);
        }

        foreach ($scopes as $scope) {
            $authCode->addScope($scope);
        }

        while ($maxGenerationAttempts-- > 0) {
            $authCode->setIdentifier($this->generateUniqueIdentifier());
            try {
                $this->authCodeRepository->persistNewAuthCode($authCode);

                return $authCode;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        // This should never be hit. It is here to work around a PHPStan false error
        return $authCode;
    }

    /**
     * Issue a refresh token that may have other scopes than the access token.
     *
     * issueRefreshToken() may be overridden, so it cannot get another parameter.
     *
     * @param string[] $scopeIdentifiers
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueRefreshTokenWithScopes(
        AccessTokenEntityInterface $accessToken,
        array $scopeIdentifiers
    ): ?RefreshTokenEntityInterface {
        $this->refreshTokenScopes = $scopeIdentifiers;

        try {
            $refreshToken = $this->issueRefreshToken($accessToken);
        } finally {
            $unusedScopes = $this->takeRefreshTokenScopes();
        }

        // An override that creates the refresh token itself does not know about the scopes, and the token then has those
        // of the access token. Any other scopes are a decision of the override.
        if (
            $refreshToken !== null
            && $unusedScopes !== null
            && $refreshToken->getScopeIdentifiers() === self::getScopeIdentifiers($accessToken)
        ) {
            $refreshToken->setScopeIdentifiers($unusedScopes);
        }

        return $refreshToken;
    }

    /**
     * @return string[]|null
     */
    private function takeRefreshTokenScopes(): ?array
    {
        $scopeIdentifiers = $this->refreshTokenScopes;
        $this->refreshTokenScopes = null;

        return $scopeIdentifiers;
    }

    /**
     * Issue a refresh token with the scopes of the access token, or those of {@see issueRefreshTokenWithScopes()}
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueRefreshToken(AccessTokenEntityInterface $accessToken): ?RefreshTokenEntityInterface
    {
        // Read this before the application is called, which may let another request run if the grant is shared
        $scopeIdentifiers = $this->takeRefreshTokenScopes() ?? self::getScopeIdentifiers($accessToken);

        if ($this->supportsGrantType($accessToken->getClient(), 'refresh_token') === false) {
            return null;
        }

        if ($this->isRefreshTokenAllowed($accessToken, $scopeIdentifiers) === false) {
            return null;
        }

        $refreshToken = $this->refreshTokenRepository->getNewRefreshToken();

        if ($refreshToken === null) {
            return null;
        }

        $refreshToken->setExpiryDateTime($this->now()->add($this->refreshTokenTTL));
        $refreshToken->setAccessToken($accessToken);
        $refreshToken->setScopeIdentifiers($scopeIdentifiers);

        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;

        while ($maxGenerationAttempts-- > 0) {
            $refreshToken->setIdentifier($this->generateUniqueIdentifier());
            try {
                $this->refreshTokenRepository->persistNewRefreshToken($refreshToken);

                return $refreshToken;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        // This should never be hit. It is here to work around a PHPStan false error
        return $refreshToken;
    }

    /**
     * Ask the policy of the refresh token repository, if it has one, whether the client may have a refresh token with
     * these scopes.
     *
     * @param string[] $scopeIdentifiers
     */
    protected function isRefreshTokenAllowed(AccessTokenEntityInterface $accessToken, array $scopeIdentifiers): bool
    {
        return !$this->refreshTokenRepository instanceof RefreshTokenPolicyInterface
            || $this->refreshTokenRepository->shouldIssueRefreshToken(
                $accessToken,
                $scopeIdentifiers,
                $this->getIdentifier()
            );
    }

    /**
     * @return string[]
     */
    protected static function getScopeIdentifiers(AccessTokenEntityInterface $accessToken): array
    {
        return array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $accessToken->getScopes()
        );
    }

    /**
     * Generate a new unique identifier.
     *
     * @return non-empty-string
     *
     * @throws OAuthServerException
     */
    protected function generateUniqueIdentifier(int $length = 40): string
    {
        try {
            if ($length < 1) {
                throw new DomainException('Length must be a positive integer');
            }

            return bin2hex(random_bytes($length));
            // @codeCoverageIgnoreStart
        } catch (TypeError | Error $e) {
            throw OAuthServerException::serverError('An unexpected error has occurred', $e);
        } catch (Exception $e) {
            // If you get this message, the CSPRNG failed hard.
            throw OAuthServerException::serverError('Could not generate a random string', $e);
        }
        // @codeCoverageIgnoreEnd
    }

    /**
     * {@inheritdoc}
     */
    public function canRespondToAccessTokenRequest(ServerRequestInterface $request): bool
    {
        $requestParameters = (array) $request->getParsedBody();

        return (
            array_key_exists('grant_type', $requestParameters)
            && $requestParameters['grant_type'] === $this->getIdentifier()
        );
    }

    /**
     * {@inheritdoc}
     */
    public function canRespondToAuthorizationRequest(ServerRequestInterface $request): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        throw new LogicException('This grant cannot validate an authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
    {
        throw new LogicException('This grant cannot complete an authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function canRespondToDeviceAuthorizationRequest(ServerRequestInterface $request): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function respondToDeviceAuthorizationRequest(ServerRequestInterface $request): DeviceCodeResponse
    {
        throw new LogicException('This grant cannot validate a device authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function completeDeviceAuthorizationRequest(string $deviceCode, string $userId, bool $userApproved): void
    {
        throw new LogicException('This grant cannot complete a device authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function setIntervalVisibility(bool $intervalVisibility): void
    {
        throw new LogicException('This grant does not support the interval parameter');
    }

    /**
     * {@inheritdoc}
     */
    public function getIntervalVisibility(): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function setIncludeVerificationUriComplete(bool $includeVerificationUriComplete): void
    {
        throw new LogicException('This grant does not support the verification_uri_complete parameter');
    }
}
