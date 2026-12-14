<?php

declare(strict_types=1);

namespace Authwerk\Jose\WebToken;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\JoseOperationFailedException;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jws\AbstractJwsSigner;
use Authwerk\Jose\WebToken\Internal\AlgorithmMap;
use Authwerk\Jose\WebToken\Internal\KeyConverter;
use Jose\Component\Signature\Algorithm\MacAlgorithm;
use Throwable;

/**
 * JWS signer backed by web-token/jwt-library.
 */
final class WebTokenJwsSigner extends AbstractJwsSigner
{
    protected function createSignature(string $signingInput, Jwk $key, SignatureAlgorithm $algorithm): string
    {
        try {
            $implementation = AlgorithmMap::signature($algorithm);
            $webTokenKey = KeyConverter::toWebToken($key);

            return $implementation instanceof MacAlgorithm
                ? $implementation->hash($webTokenKey, $signingInput)
                : $implementation->sign($webTokenKey, $signingInput);
        } catch (Throwable $e) {
            throw new JoseOperationFailedException(\sprintf('Signing with "%s" failed.', $algorithm->value), 0, $e);
        }
    }
}
