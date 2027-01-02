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

/**
 * Lets a server leave the `hint` out of its error responses.
 */
trait ErrorHintTrait
{
    private bool $errorHintsHidden = false;

    /**
     * Leave the `hint` member out of all error responses. It is not part of any RFC, and tells details about the server
     * that help developers, but attackers too.
     *
     * OAuthServerException::getHint() still returns it, for the log of the application.
     */
    public function hideErrorHints(): void
    {
        $this->errorHintsHidden = true;
    }

    private function applyErrorHintOption(OAuthServerException $exception): OAuthServerException
    {
        return $this->errorHintsHidden ? $exception->withoutHint() : $exception;
    }
}
