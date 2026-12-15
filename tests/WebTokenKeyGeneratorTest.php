<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Jwk\KeyType;
use Sritterkh\Jose\WebToken\Internal\KeyConverter;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;

#[CoversClass(WebTokenKeyGenerator::class)]
#[CoversClass(KeyConverter::class)]
final class WebTokenKeyGeneratorTest extends TestCase
{
    /**
     * @return iterable<string, array{SignatureAlgorithm}>
     */
    public static function nonRsaSignatureAlgorithms(): iterable
    {
        foreach (SignatureAlgorithm::cases() as $algorithm) {
            if ($algorithm->keyType() !== KeyType::Rsa) {
                yield $algorithm->value => [$algorithm];
            }
        }
    }

    #[Test]
    #[DataProvider('nonRsaSignatureAlgorithms')]
    public function generatedSigningKeysAreRestrictedToTheirAlgorithm(SignatureAlgorithm $algorithm): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey($algorithm);

        self::assertTrue($key->isPrivate());
        self::assertSame('sig', $key->use());
        self::assertSame($algorithm->value, $key->algorithm());
        self::assertSame($key->thumbprint(), $key->keyId());
        self::assertNotSame([], KeySelector::forSigning(new JwkSet($key), $algorithm));
    }

    #[Test]
    public function rsaKeysHaveTheConfiguredSize(): void
    {
        $key = new WebTokenKeyGenerator(rsaKeySize: 3072)->generateSigningKey(SignatureAlgorithm::PS256, 'client-key-2026');

        self::assertSame(KeyType::Rsa, $key->type);
        self::assertSame(3072, $key->size());
        self::assertSame('client-key-2026', $key->keyId());
    }

    #[Test]
    public function encryptionKeysMatchTheirAlgorithms(): void
    {
        $generator = new WebTokenKeyGenerator(keyAgreementCurve: 'P-384');

        $ecdh = $generator->generateEncryptionKey(KeyEncryptionAlgorithm::EcdhEsA128Kw, ContentEncryptionAlgorithm::A128Gcm);
        $direct = $generator->generateEncryptionKey(KeyEncryptionAlgorithm::Direct, ContentEncryptionAlgorithm::A256CbcHs512);
        $wrap = $generator->generateEncryptionKey(KeyEncryptionAlgorithm::A192Kw, ContentEncryptionAlgorithm::A128Gcm);

        self::assertSame('P-384', $ecdh->curve());
        self::assertSame('enc', $ecdh->use());
        self::assertSame(512, $direct->size());
        self::assertSame('dir', $direct->algorithm());
        self::assertSame(192, $wrap->size());
    }

    #[Test]
    public function x25519CanBeUsedForKeyAgreement(): void
    {
        $key = new WebTokenKeyGenerator(keyAgreementCurve: 'X25519')->generateEncryptionKey(KeyEncryptionAlgorithm::EcdhEs, ContentEncryptionAlgorithm::A256Gcm);

        self::assertSame(KeyType::OctetKeyPair, $key->type);
        self::assertSame('X25519', $key->curve());
    }

    #[Test]
    #[TestWith([1024, 'P-256'])]
    #[TestWith([2049, 'P-256'])]
    #[TestWith([2048, 'secp256k1'])]
    #[TestWith([2048, 'Ed25519'])]
    public function invalidOptionsAreRejected(int $rsaKeySize, string $curve): void
    {
        $this->expectException(InvalidArgumentException::class);

        new WebTokenKeyGenerator($rsaKeySize, $curve);
    }
}
