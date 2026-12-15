<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken;

use Jose\Component\Signature\Algorithm\MacAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseOperationFailedException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jws\AbstractJwsSigner;
use Sritterkh\Jose\WebToken\Internal\AlgorithmMap;
use Sritterkh\Jose\WebToken\Internal\KeyConverter;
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
