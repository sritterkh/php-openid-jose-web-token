# sritterkh/jose-web-token

**JOSE backend for php-oauth-oidc based on [web-token/jwt-library](https://github.com/web-token/jwt-framework).**

[![CI](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/sritterkh/php-oauth-oidc/graph/badge.svg?flag=jose-web-token)](https://codecov.io/gh/sritterkh/php-oauth-oidc?flags[0]=jose-web-token)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](https://github.com/sritterkh/php-oauth-oidc/blob/main/phpstan.neon.dist)
[![Packagist Version](https://img.shields.io/packagist/v/sritterkh/jose-web-token.svg)](https://packagist.org/packages/sritterkh/jose-web-token)
[![Downloads](https://img.shields.io/packagist/dt/sritterkh/jose-web-token.svg)](https://packagist.org/packages/sritterkh/jose-web-token)
[![PHP](https://img.shields.io/packagist/dependency-v/sritterkh/jose-web-token/php.svg)](https://packagist.org/packages/sritterkh/jose-web-token)
[![License](https://img.shields.io/packagist/l/sritterkh/jose-web-token.svg)](LICENSE)

Part of [php-oauth-oidc](https://github.com/sritterkh/php-oauth-oidc). Implements the contracts of
[`sritterkh/jose`](https://github.com/sritterkh/php-jose) with web-token, the only PHP library covering JWE completely.

> [!NOTE]
> This is a read-only split of the php-oauth-oidc monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-oauth-oidc).

## Installation

```bash
composer require sritterkh/jose-web-token
```

Requires the `openssl` extension. Install `sodium` for EdDSA/Ed25519 and X25519, and `gmp` for fast elliptic curve
operations.

## Usage

```php
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;

$jose = new WebTokenJoseProvider();

// Optional: customise key generation
$jose = new WebTokenJoseProvider(new WebTokenKeyGenerator(rsaKeySize: 3072, keyAgreementCurve: 'X25519'));
```

The provider is stateless and can be shared by any number of OAuth/OIDC clients. See the
[`sritterkh/jose` documentation](https://github.com/sritterkh/php-jose#usage) for signing, verification and encryption.

## Supported algorithms

| Purpose | Algorithms |
|---|---|
| Signatures | RS256/384/512, PS256/384/512, ES256/384/512, EdDSA, Ed25519, HS256/384/512 |
| Key management | RSA-OAEP, RSA-OAEP-256, ECDH-ES (+A128KW/A192KW/A256KW), A128KW/A192KW/A256KW, A128GCMKW/A192GCMKW/A256GCMKW, dir |
| Content encryption | A128CBC-HS256, A192CBC-HS384, A256CBC-HS512, A128GCM, A192GCM, A256GCM |

Every combination is covered by round-trip tests; signatures are additionally checked against the examples of RFC 7515
and RFC 8037.

## License

MIT, see [LICENSE](LICENSE).
