<?php

/**
 * @author      Sebastiano Degan <sebdeg87@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\RedirectUriValidators;

use League\Uri\Contracts\UriException;
use League\Uri\Uri;

use function in_array;
use function is_string;
use function preg_match;

class RedirectUriValidator implements RedirectUriValidatorInterface
{
    /**
     * Matches the URI as it was sent, because browsers do not agree with every parser on what the host is.
     */
    private const LOCALHOST_PATTERN = '/\A(http:\/\/localhost)(?::([1-9]\d{0,4}))?((?:[\/?].*)?)\z/s';

    /**
     * @var string[]
     */
    private array $allowedRedirectUris;

    /**
     * New validator instance for the given uri
     *
     * @param string[]|string $allowedRedirectUris
     * @param bool            $allowAnyLocalhostPort Whether the port may also differ for "http://localhost", which
     *                                               RFC 8252, section 8.3 does not recommend, but many apps use
     */
    public function __construct(array|string $allowedRedirectUris, private bool $allowAnyLocalhostPort = false)
    {
        if (is_string($allowedRedirectUris)) {
            $this->allowedRedirectUris = [$allowedRedirectUris];
        } else {
            $this->allowedRedirectUris = $allowedRedirectUris;
        }
    }

    /**
     * Validates the redirect uri.
     *
     * @return bool Return true if valid, false otherwise
     */
    public function validateRedirectUri(string $redirectUri): bool
    {
        if ($this->isLoopbackUri($redirectUri)) {
            return $this->matchUriExcludingPort($redirectUri);
        }

        return $this->matchExactUri($redirectUri)
            || ($this->allowAnyLocalhostPort && $this->matchLocalhostUriExcludingPort($redirectUri));
    }

    /**
     * According to section 7.3 of rfc8252, loopback uris are:
     *   - "http://127.0.0.1:{port}/{path}" for IPv4
     *   - "http://[::1]:{port}/{path}" for IPv6
     */
    private function isLoopbackUri(string $redirectUri): bool
    {
        try {
            $uri = Uri::new($redirectUri);
        } catch (UriException) {
            return false;
        }

        return $uri->getScheme() === 'http'
            && (in_array($uri->getHost(), ['127.0.0.1', '[::1]'], true));
    }

    /**
     * Find an exact match among allowed uris
     */
    private function matchExactUri(string $redirectUri): bool
    {
        return in_array($redirectUri, $this->allowedRedirectUris, true);
    }

    /**
     * Find a match among allowed uris, allowing for different port numbers
     *
     * An allowed uri that cannot be parsed matches nothing. It must not keep the client from using its other ones.
     */
    private function matchUriExcludingPort(string $redirectUri): bool
    {
        $parsedUrl = $this->parseUrlAndRemovePort($redirectUri);

        foreach ($this->allowedRedirectUris as $allowedRedirectUri) {
            try {
                if ($parsedUrl === $this->parseUrlAndRemovePort($allowedRedirectUri)) {
                    return true;
                }
            } catch (UriException) {
                continue;
            }
        }

        return false;
    }

    /**
     * Find a match for a "http://localhost" uri among allowed uris. Everything but the port has to be identical
     */
    private function matchLocalhostUriExcludingPort(string $redirectUri): bool
    {
        $withoutPort = $this->removeLocalhostPort($redirectUri);

        if ($withoutPort === null) {
            return false;
        }

        foreach ($this->allowedRedirectUris as $allowedRedirectUri) {
            if ($withoutPort === $this->removeLocalhostPort($allowedRedirectUri)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return string|null Null if this is not a "http://localhost" uri
     */
    private function removeLocalhostPort(string $uri): ?string
    {
        return preg_match(self::LOCALHOST_PATTERN, $uri, $matches) === 1 && (int) $matches[2] <= 65535
            ? $matches[1] . $matches[3]
            : null;
    }

    /**
     * Parse an url like \parse_url, excluding the port
     */
    private function parseUrlAndRemovePort(string $url): string
    {
        $uri = Uri::new($url);

        return (string) $uri->withPort(null);
    }
}
