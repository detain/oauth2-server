<?php

/**
 * Encrypt/decrypt with encryptionKey.
 *
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Exception\EnvironmentIsBrokenException;
use Defuse\Crypto\Exception\WrongKeyOrModifiedCiphertextException;
use Defuse\Crypto\Key;
use Exception;
use InvalidArgumentException;
use LogicException;
use SensitiveParameter;

use function in_array;
use function is_string;

trait CryptTrait
{
    protected string|Key|null $encryptionKey = null;

    /**
     * @var array<Key|string>
     */
    private array $previousEncryptionKeys = [];

    /**
     * Encrypt data with encryptionKey.
     *
     * @throws LogicException
     */
    protected function encrypt(string $unencryptedData): string
    {
        try {
            if ($this->encryptionKey instanceof Key) {
                return Crypto::encrypt($unencryptedData, $this->encryptionKey);
            }

            if (is_string($this->encryptionKey)) {
                return Crypto::encryptWithPassword($unencryptedData, $this->encryptionKey);
            }

            throw new LogicException('Encryption key not set when attempting to encrypt');
        } catch (Exception $e) {
            throw new LogicException($e->getMessage(), 0, $e);
        }
    }

    /**
     * Decrypt data with encryptionKey, or with one of the previous keys if that is the wrong one.
     *
     * @throws LogicException
     */
    protected function decrypt(string $encryptedData): string
    {
        try {
            return $this->decryptWithKey($encryptedData, $this->encryptionKey);
        } catch (InvalidArgumentException $exception) {
            foreach ($this->previousEncryptionKeys as $key) {
                try {
                    return $this->decryptWithKey($encryptedData, $key);
                } catch (InvalidArgumentException) {
                    continue;
                }
            }

            throw $exception;
        }
    }

    /**
     * @throws InvalidArgumentException If this is the wrong key
     * @throws LogicException
     */
    private function decryptWithKey(
        string $encryptedData,
        #[SensitiveParameter]
        Key|string|null $key
    ): string {
        try {
            if ($key instanceof Key) {
                return Crypto::decrypt($encryptedData, $key);
            }

            if (is_string($key)) {
                return Crypto::decryptWithPassword($encryptedData, $key);
            }

            throw new LogicException('Encryption key not set when attempting to decrypt');
        } catch (WrongKeyOrModifiedCiphertextException $e) {
            $exceptionMessage = 'The authcode or decryption key/password used '
                . 'is not correct';

            throw new InvalidArgumentException($exceptionMessage, 0, $e);
        } catch (EnvironmentIsBrokenException $e) {
            $exceptionMessage = 'Auth code decryption failed. This is likely '
                . 'due to an environment issue or runtime bug in the '
                . 'decryption library';

            throw new LogicException($exceptionMessage, 0, $e);
        } catch (Exception $e) {
            throw new LogicException($e->getMessage(), 0, $e);
        }
    }

    public function setEncryptionKey(
        #[SensitiveParameter]
        Key|string|null $key = null
    ): void {
        $this->encryptionKey = $key;
    }

    /**
     * Set the keys that were used before the current one. They only decrypt, so what was encrypted with them stays valid
     * after the key has been changed.
     *
     * @param array<Key|string> $keys
     *
     * @throws InvalidArgumentException If a key is empty, because anybody could encrypt with it
     */
    public function setPreviousEncryptionKeys(
        #[SensitiveParameter]
        array $keys
    ): void {
        if (in_array('', $keys, true)) {
            throw new InvalidArgumentException('An encryption key cannot be empty');
        }

        $this->previousEncryptionKeys = $keys;
    }
}
