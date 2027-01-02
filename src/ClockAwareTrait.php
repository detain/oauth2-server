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

use DateTimeImmutable;
use Psr\Clock\ClockInterface;

/**
 * Implements ClockAwareInterface. Without a clock the system time is used.
 */
trait ClockAwareTrait
{
    private ?ClockInterface $clock = null;

    public function setClock(ClockInterface $clock): void
    {
        $this->clock = $clock;
    }

    /**
     * Let something that works for this object use the same clock. If none was set here, it keeps its own.
     *
     * @internal
     */
    public function shareClockWith(?object $object): void
    {
        if ($this->clock !== null && $object instanceof ClockAwareInterface) {
            $object->setClock($this->clock);
        }
    }

    protected function now(): DateTimeImmutable
    {
        return $this->clock?->now() ?? new DateTimeImmutable();
    }
}
