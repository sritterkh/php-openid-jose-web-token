<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Jwe\AbstractJweDecrypter;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\WebToken\Internal\AlgorithmMap;
use Sritterkh\Jose\WebToken\Internal\KeyConverter;
use Throwable;

/**
 * JWE decrypter backed by web-token/jwt-library.
 */
final class WebTokenJweDecrypter extends AbstractJweDecrypter
{
    protected function decryptWithKey(
        string $token,
        Jwk $key,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
    ): ?string {
        try {
            // The algorithm manager only contains the two algorithms the caller allowed and the header names.
            $decrypter = new JWEDecrypter(new AlgorithmManager([
                AlgorithmMap::keyEncryption($algorithm),
                AlgorithmMap::contentEncryption($contentAlgorithm),
            ]));

            $jwe = new CompactSerializer()->unserialize($token);
            if (!$decrypter->decryptUsingKey($jwe, KeyConverter::toWebTokenForEncryption($key, $algorithm), 0)) {
                return null;
            }

            return $jwe->getPayload();
        } catch (Throwable) {
            return null;
        }
    }
}
