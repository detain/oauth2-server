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

use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;

use function count;
use function preg_match;

/**
 * Reads the access token from the `Authorization` header (RFC 6750, section 2.1).
 *
 * @internal
 */
final class BearerCredentials
{
    /**
     * @return non-empty-string
     *
     * @throws OAuthServerException Without an error about the token, because there is none (RFC 6750, section 3.1)
     */
    public static function getToken(ServerRequestInterface $request): string
    {
        if ($request->hasHeader('authorization') === false) {
            throw OAuthServerException::accessDenied('Missing "Authorization" header');
        }

        $header = $request->getHeader('authorization');

        // With several headers, something in front of this server may have looked at another one
        if (count($header) !== 1 || preg_match('/^\s*Bearer\s+(\S+)\s*$/i', $header[0], $matches) !== 1) {
            throw OAuthServerException::accessDenied('Missing "Bearer" token');
        }

        return $matches[1];
    }
}
