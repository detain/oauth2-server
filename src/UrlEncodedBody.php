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

use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

use function stripos;
use function strlen;

/**
 * The raw form body of a request, which still has all values of a repeated parameter.
 *
 * @internal
 */
final class UrlEncodedBody
{
    /**
     * Read the raw body, up to just over the allowed size, so that the caller can tell if it is too large. Empty if it is
     * not available.
     */
    public static function read(ServerRequestInterface $request, int $maxBytes): string
    {
        $body = $request->getBody();

        if (
            stripos($request->getHeaderLine('Content-Type'), 'application/x-www-form-urlencoded') !== 0
            || !$body->isReadable()
            || !$body->isSeekable()
        ) {
            return '';
        }

        try {
            $position = $body->tell();
            $body->rewind();
            $contents = '';

            while (strlen($contents) <= $maxBytes && ($chunk = $body->read(8192)) !== '') {
                $contents .= $chunk;
            }

            $body->seek($position);
        } catch (RuntimeException) {
            return '';
        }

        return $contents;
    }
}
