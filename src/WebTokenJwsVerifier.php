<?php

declare(strict_types=1);

namespace Authwerk\Jose\WebToken;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jws\AbstractJwsVerifier;
use Authwerk\Jose\WebToken\Internal\AlgorithmMap;
use Authwerk\Jose\WebToken\Internal\KeyConverter;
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
