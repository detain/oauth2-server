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

use Psr\Clock\ClockInterface;

/**
 * Anything that compares times or tells how long something is valid, and can do so with another clock than that of the
 * system.
 */
interface ClockAwareInterface
{
    public function setClock(ClockInterface $clock): void;
}
