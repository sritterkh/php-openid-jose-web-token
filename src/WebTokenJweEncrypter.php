<?php

declare(strict_types=1);

namespace Authwerk\Jose\WebToken;

use Authwerk\Jose\Algorithm\ContentEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\KeyEncryptionAlgorithm;
use Authwerk\Jose\Exception\JoseOperationFailedException;
use Authwerk\Jose\Jwe\AbstractJweEncrypter;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\WebToken\Internal\AlgorithmMap;
use Authwerk\Jose\WebToken\Internal\KeyConverter;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\Serializer\CompactSerializer;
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

            return (new CompactSerializer())->serialize($jwe, 0);
        } catch (Throwable $e) {
            throw new JoseOperationFailedException(
                \sprintf('Encryption with "%s" / "%s" failed.', $algorithm->value, $contentAlgorithm->value),
                0,
                $e,
            );
        }
    }
}
