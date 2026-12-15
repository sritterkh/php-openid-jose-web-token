<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jws\AbstractJwsVerifier;
use Sritterkh\Jose\WebToken\Internal\AlgorithmMap;
use Sritterkh\Jose\WebToken\Internal\KeyConverter;
use Throwable;

/**
 * JWS verifier backed by web-token/jwt-library.
 */
final class WebTokenJwsVerifier extends AbstractJwsVerifier
{
    protected function verifySignature(string $signingInput, string $signature, Jwk $key, SignatureAlgorithm $algorithm): bool
    {
        try {
            return AlgorithmMap::signature($algorithm)->verify(KeyConverter::toWebToken($key), $signingInput, $signature);
        } catch (Throwable) {
            // Malformed signatures (e.g. wrong ECDSA length) are verification failures, not errors.
            return false;
        }
    }
}
