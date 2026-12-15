<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken;

use Closure;
use InvalidArgumentException;
use Jose\Component\Core\JWK as WebTokenJwk;
use Jose\Component\KeyManagement\JWKFactory;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseOperationFailedException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\KeyGenerator;
use Sritterkh\Jose\Jwk\KeyType;
use Sritterkh\Jose\WebToken\Internal\KeyConverter;
use Throwable;

/**
 * Key generator backed by web-token/jwt-library.
 */
final class WebTokenKeyGenerator implements KeyGenerator
{
    /**
     * @param int    $rsaKeySize      modulus size for generated RSA keys, at least 2048 bits
     * @param string $keyAgreementCurve curve for ECDH-ES keys: "P-256", "P-384", "P-521" or "X25519"
     */
    public function __construct(
        private readonly int $rsaKeySize = 2048,
        private readonly string $keyAgreementCurve = 'P-256',
    ) {
        if ($rsaKeySize < 2048 || $rsaKeySize % 8 !== 0) {
            throw new InvalidArgumentException('The RSA key size must be a multiple of 8 and at least 2048 bits.');
        }
        if (!\in_array($keyAgreementCurve, ['P-256', 'P-384', 'P-521', 'X25519'], true)) {
            throw new InvalidArgumentException(\sprintf('The curve "%s" is not supported for key agreement.', $keyAgreementCurve));
        }
    }

    public function generateSigningKey(SignatureAlgorithm $algorithm, ?string $keyId = null): Jwk
    {
        $values = ['use' => 'sig', 'alg' => $algorithm->value];

        return $this->finish(fn(JWKFactory $factory): WebTokenJwk => match ($algorithm->keyType()) {
            KeyType::Rsa => $factory->rsa($this->rsaKeySize, $values),
            KeyType::EllipticCurve, KeyType::OctetKeyPair => $this->curveKey($factory, $algorithm, $values),
            KeyType::Octet => $factory->oct($algorithm->minimumKeySize() ?? 256, $values),
        }, $keyId);
    }

    public function generateEncryptionKey(
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
        ?string $keyId = null,
    ): Jwk {
        $values = ['use' => 'enc', 'alg' => $algorithm->value];

        return $this->finish(fn(JWKFactory $factory): WebTokenJwk => match (true) {
            $algorithm === KeyEncryptionAlgorithm::Direct => $factory->oct($contentAlgorithm->keySize(), $values),
            $algorithm->isSymmetric() => $factory->oct($algorithm->symmetricKeySize() ?? 256, $values),
            $algorithm->keyTypes() === [KeyType::Rsa] => $factory->rsa($this->rsaKeySize, $values),
            $this->keyAgreementCurve === 'X25519' => $factory->okp('X25519', $values),
            default => $factory->ec($this->keyAgreementCurve, $values),
        }, $keyId);
    }

    /**
     * @param array<string, string> $values
     */
    private function curveKey(JWKFactory $factory, SignatureAlgorithm $algorithm, array $values): WebTokenJwk
    {
        $curve = ($algorithm->curves() ?? ['P-256'])[0];

        return $algorithm->keyType() === KeyType::OctetKeyPair
            ? $factory->okp($curve, $values)
            : $factory->ec($curve, $values);
    }

    /**
     * @param Closure(JWKFactory): WebTokenJwk $generate
     */
    private function finish(Closure $generate, ?string $keyId): Jwk
    {
        try {
            $key = KeyConverter::fromWebToken($generate(new JWKFactory()));
        } catch (Throwable $e) {
            throw new JoseOperationFailedException('Key generation failed.', 0, $e);
        }

        return $key->withKeyId($keyId ?? $key->thumbprint());
    }
}
