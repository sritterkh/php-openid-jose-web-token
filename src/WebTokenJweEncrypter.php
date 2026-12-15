<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Exception\JoseOperationFailedException;
use Sritterkh\Jose\Jwe\AbstractJweEncrypter;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\WebToken\Internal\AlgorithmMap;
use Sritterkh\Jose\WebToken\Internal\KeyConverter;
use Throwable;

/**
 * JWE encrypter backed by web-token/jwt-library.
 */
final class WebTokenJweEncrypter extends AbstractJweEncrypter
{
    protected function encryptWithKey(string $plaintext, array $header, Jwk $recipientKey): string
    {
        $algorithm = KeyEncryptionAlgorithm::fromHeader($header);
        $contentAlgorithm = ContentEncryptionAlgorithm::fromHeader($header);

        try {
            $builder = new JWEBuilder(new AlgorithmManager([
                AlgorithmMap::keyEncryption($algorithm),
                AlgorithmMap::contentEncryption($contentAlgorithm),
            ]));

            $jwe = $builder
                ->create()
                ->withPayload($plaintext)
                ->withSharedProtectedHeader($header)
                ->addRecipient(KeyConverter::toWebTokenForEncryption($recipientKey, $algorithm))
                ->build();

            return new CompactSerializer()->serialize($jwe, 0);
        } catch (Throwable $e) {
            throw new JoseOperationFailedException(
                \sprintf('Encryption with "%s" / "%s" failed.', $algorithm->value, $contentAlgorithm->value),
                0,
                $e,
            );
        }
    }
}
