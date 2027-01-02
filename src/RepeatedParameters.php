<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;

use function array_key_exists;
use function array_key_first;
use function in_array;
use function is_array;
use function parse_str;
use function preg_match;
use function strcspn;
use function strlen;
use function strspn;
use function substr;
use function urldecode;
use function urlencode;

/**
 * Refuses requests that have a parameter more than once (RFC 6749, sections 3.1 and 3.2).
 *
 * PHP only keeps the last value, while a proxy, a log or the application may use the first one. The repetition is only
 * visible in the raw request. If that is not available, the request is accepted.
 *
 * Parameters in the array syntax of PHP, such as `name[]=a&name[]=b`, count as one. No parameter of the specifications has
 * that form, and all code of this library that reads one refuses an array.
 *
 * @internal
 */
final class RepeatedParameters
{
    /**
     * The default limit of PHP for the size of a form
     */
    private const MAX_BODY_BYTES = 8388608;

    /**
     * Ten times as many as PHP parses by default
     */
    private const MAX_PARAMETERS = 10000;

    /**
     * @param string[] $repeatable Parameters that a specification allows more than once
     *
     * @throws OAuthServerException
     */
    public static function refuseInBody(ServerRequestInterface $request, array $repeatable = []): void
    {
        $body = UrlEncodedBody::read($request, self::MAX_BODY_BYTES);

        if (strlen($body) > self::MAX_BODY_BYTES) {
            throw self::requestTooLarge();
        }

        self::refuse($body, (array) $request->getParsedBody(), $repeatable);
    }

    /**
     * @param string[] $repeatable Parameters that a specification allows more than once
     *
     * @throws OAuthServerException Without a redirect, because the client or the redirect URI may be what is repeated
     */
    public static function refuseInQuery(ServerRequestInterface $request, array $repeatable = []): void
    {
        self::refuse($request->getUri()->getQuery(), $request->getQueryParams(), $repeatable);
    }

    /**
     * @param array<array-key, mixed> $parsed
     * @param string[]                $repeatable
     *
     * @throws OAuthServerException
     */
    private static function refuse(string $encoded, array $parsed, array $repeatable): void
    {
        $length = strlen($encoded);
        $parameters = 0;
        $isArray = [];

        // Does not split the whole string at once, which needs many times its size in memory
        for ($offset = 0; ($offset += strspn($encoded, '&', $offset)) < $length; $offset += strcspn($encoded, '&', $offset)) {
            if (++$parameters > self::MAX_PARAMETERS) {
                throw self::requestTooLarge();
            }

            [$name, $hasArraySyntax] = self::parseName(
                urldecode(substr($encoded, $offset, strcspn($encoded, '=&', $offset)))
            );

            // A parameter that something has removed from the parsed ones does no harm
            if (!array_key_exists($name, $parsed) || in_array((string) $name, $repeatable, true)) {
                continue;
            }

            if (isset($isArray[$name]) && !($isArray[$name] && $hasArraySyntax)) {
                throw OAuthServerException::invalidRequest(
                    (string) $name,
                    'The `' . urlencode((string) $name) . '` parameter must not be repeated'
                );
            }

            $isArray[$name] = $hasArraySyntax;
        }
    }

    /**
     * Get the name that PHP gives to a parameter. It changes some, for example "client.id" to "client_id".
     *
     * @return array{array-key, bool} The name, and whether it has the syntax of an array
     */
    private static function parseName(string $name): array
    {
        if (preg_match('/^[a-z_]++$/D', $name) === 1) {
            return [$name, false];
        }

        parse_str(urlencode($name) . '=', $parsed);
        $parsedName = array_key_first($parsed) ?? '';

        return [$parsedName, is_array($parsed[$parsedName] ?? null)];
    }

    private static function requestTooLarge(): OAuthServerException
    {
        return new OAuthServerException('The request is too large.', 3, 'invalid_request', 413);
    }
}
