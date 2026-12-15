<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken\Internal;

use Jose\Component\Core\JWK as WebTokenJwk;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;

/**
 * Converts between sritterkh/jose and web-token key objects.
 *
 * @internal
 */
final class KeyConverter
{
    private function __construct() {}

    public static function toWebToken(Jwk $key): WebTokenJwk
    {
        return new WebTokenJwk($key->toArray());
    }

    /**
     * Converts a key for JWE operations.
     *
     * For direct encryption ("dir"), web-token expects the content encryption algorithm in the key's "alg" member,
     * while sritterkh/jose (like most implementations) uses "dir". The policy layer has already checked the
     * key, so the member is removed before handing the key to web-token.
     */
    public static function toWebTokenForEncryption(Jwk $key, KeyEncryptionAlgorithm $algorithm): WebTokenJwk
    {
        $parameters = $key->toArray();
        if ($algorithm === KeyEncryptionAlgorithm::Direct) {
            unset($parameters['alg']);
        }

        return new WebTokenJwk($parameters);
    }

    public static function fromWebToken(WebTokenJwk $key): Jwk
    {
        /** @var array<string, mixed> $parameters */
        $parameters = $key->all();

        return Jwk::fromArray($parameters);
    }
}
