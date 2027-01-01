---
layout: default
title: Installation
permalink: /installation/
---

# Installation

The recommended installation method is using [Composer](https://getcomposer.org).

In your project root just run:

~~~ shell
composer require league/oauth2-server
~~~

This installs the latest release from Packagist.

### The unreleased version

Much of this documentation describes the unreleased version of this fork, and says so on each page. **The release on Packagist does not have these features.** To get them, install the fork from its repository:

~~~ shell
composer config repositories.oauth2-server vcs https://github.com/detain/oauth2-server
composer require league/oauth2-server:dev-master
~~~

`dev-master` changes with every commit. In production, pin the commit that you have tested, and read the [upgrade guide](/upgrade-guide/) before you change it:

~~~ shell
composer require "league/oauth2-server:dev-master#<commit hash>"
~~~

### After the installation

Ensure that you’ve set up your project to [autoload Composer-installed packages](https://getcomposer.org/doc/01-basic-usage.md#autoloading).

Depending on [which grant](/authorization-server/which-grant/) you are implementing you will need to implement a number of repository interfaces. Each grant documentation page lists which repositories are required, and each repository interface has its own documentation page.

The repositories are expected to return (on success) instances of [entity interfaces](https://github.com/thephpleague/oauth2-server/tree/master/src/Entities); to make integration with your existing entities and models as easy as possible though, all required methods have been implemented as traits that you can use.

## Generating public and private keys

The public/private key pair is used to sign and verify JWTs transmitted. The _Authorization Server_ possesses the private key to sign tokens and the _Resource Server_ possesses the corresponding public key to verify the signatures. To generate the private key run this command on the terminal:

~~~ shell
openssl genrsa -out private.key 2048
~~~

If you want to provide a passphrase for your private key run this command instead:

~~~ shell
openssl genrsa -aes128 -passout pass:_passphrase_ -out private.key 2048
~~~

then extract the public key from the private key:

~~~ shell
openssl rsa -in private.key -pubout -out public.key
~~~

or use your passphrase if provided on private key generation:

~~~ shell
openssl rsa -in private.key -passin pass:_passphrase_ -pubout -out public.key
~~~

Pass the private key to `AuthorizationServer` to sign access tokens. Keep it secret and outside the web root. If you pass the path of the file, **it has to be absolute**, such as `file:///path/to/private.key` with three slashes.

If you protected the private key with a passphrase, supply it when loading the key.

Pass the corresponding public key to `ResourceServer` to verify access token signatures.

### Which keys are supported

_EC keys are supported in the unreleased version of this fork._

The key decides how access tokens are signed. There is no setting for the algorithm:

| Key | Algorithm |
| --- | --- |
| RSA, at least 2048 bits | RS256 |
| EC with the curve P-256 | ES256 |
| EC with the curve P-384 | ES384 |
| EC with the curve P-521 | ES512 |

Any other key, such as a shorter RSA key, Ed25519 or the curve secp256k1, is refused with a `LogicException` when you create the server.

Signatures of an EC key are much shorter, so the access tokens are too. To generate one:

~~~ shell
openssl ecparam -name prime256v1 -genkey -noout -out private.key
openssl pkey -in private.key -pubout -out public.key
~~~

* **Everything that verifies your access tokens has to support the algorithm.** The resource server of this library does, in the same version. If other software verifies them, check that first. RFC 9068 only requires RS256 for [JWT profile access tokens](/authorization-server/jwt-access-tokens/).
* A server only knows one key. If you replace it, access tokens that were signed with the old one are rejected at once. Refresh tokens are not affected, so clients can get a new access token.
* A file with both the private and the public key or certificate also works as the public key. There must be no text behind an `-----END ...-----` line, or that block is skipped. Better keep the private key away from resource servers.
* Keep the private key readable for the web server only (600 or 660), and the public key writable for its owner only (644). Otherwise a notice is raised.

## Generating encryption keys

`AuthorizationServer` uses a separate encryption key to encrypt authorization codes and refresh tokens. It accepts a `string` password or a `\Defuse\Crypto\Key` object from the [Secure PHP Encryption Library](https://github.com/defuse/php-encryption).

### string password

A `string` password can vary in strength depending on the password chosen. To turn it into a strong encryption key the [PBKDF2](https://en.wikipedia.org/wiki/PBKDF2) key derivation function is used.
This function derives an encryption key from a password and is slow by design. It uses a lot of CPU resources for a fraction of a second, applying key stretching to the password to reduce vulnerability to brute force attacks.

To generate a `string` password for the `AuthorizationServer`, you can run the following command in the terminal:

~~~ shell
php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
~~~

### Key object

A `\Defuse\Crypto\Key` is a strong encryption key. This removes the need to use a slow key derivation function, reducing encryption and decryption times compared to using a `string` password.

A `Key` can be generated with the `generate-defuse-key` script. To generate a `Key` for the `AuthorizationServer` run the following command in the terminal:

~~~ shell
vendor/bin/generate-defuse-key
~~~

The `string` can be loaded as a `Key` with `Key::loadFromAsciiSafeString($string)`. For example:

```php
  use Defuse\Crypto\Key;
  use League\OAuth2\Server\AuthorizationServer;

  $server = new AuthorizationServer(
      $clientRepository,
      $accessTokenRepository,
      $scopeRepository,
      $privateKeyPath,
      Key::loadFromAsciiSafeString($encryptionKey)
);
```
