<?php

declare(strict_types=1);

namespace LeagueTests\Utils;

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use InvalidArgumentException;
use LeagueTests\Stubs\CryptTraitStub;
use LogicException;
use PHPUnit\Framework\TestCase;

use function base64_encode;
use function random_bytes;

class CryptTraitTest extends TestCase
{
    protected CryptTraitStub $cryptStub;

    protected function setUp(): void
    {
        $this->cryptStub = new CryptTraitStub();
    }

    public function testEncryptDecryptWithPassword(): void
    {
        $this->cryptStub->setEncryptionKey(base64_encode(random_bytes(36)));

        $this->encryptDecrypt();
    }

    public function testEncryptDecryptWithKey(): void
    {
        $this->cryptStub->setEncryptionKey(Key::createNewRandomKey());

        $this->encryptDecrypt();
    }

    public function testPreviousKeysOnlyDecrypt(): void
    {
        $oldest = Key::createNewRandomKey();
        $old = 'password';
        $current = Key::createNewRandomKey();
        $encrypted = [];

        foreach ([$oldest, $old, $current] as $key) {
            $this->cryptStub->setEncryptionKey($key);
            $encrypted[] = $this->cryptStub->doEncrypt('payload');
        }

        $this->cryptStub->setPreviousEncryptionKeys([$old, $oldest]);

        foreach ($encrypted as $ciphertext) {
            self::assertSame('payload', $this->cryptStub->doDecrypt($ciphertext));
        }

        self::assertSame('payload', Crypto::decrypt($this->cryptStub->doEncrypt('payload'), $current));

        // A key that is no longer listed
        $this->cryptStub->setPreviousEncryptionKeys([$old]);
        $this->expectException(InvalidArgumentException::class);

        $this->cryptStub->doDecrypt($encrypted[0]);
    }

    public function testPreviousKeysDoNotReplaceTheCurrentOne(): void
    {
        $key = Key::createNewRandomKey();
        $encrypted = Crypto::encrypt('payload', $key);
        $this->cryptStub->setEncryptionKey(null);
        $this->cryptStub->setPreviousEncryptionKeys([$key]);

        try {
            $this->cryptStub->doDecrypt($encrypted);
            self::fail('There is no encryption key');
        } catch (LogicException $exception) {
            self::assertNotInstanceOf(InvalidArgumentException::class, $exception);
        }
    }

    public function testEmptyPreviousKeyIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->cryptStub->setPreviousEncryptionKeys([Key::createNewRandomKey(), '']);
    }

    private function encryptDecrypt(): void
    {
        $payload = 'alex loves whisky';
        $encrypted = $this->cryptStub->doEncrypt($payload);
        $plainText = $this->cryptStub->doDecrypt($encrypted);

        self::assertNotEquals($payload, $encrypted);
        self::assertEquals($payload, $plainText);
    }
}
