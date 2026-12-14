<?php

declare(strict_types=1);

namespace Authwerk\Jose\WebToken\Tests;

use Authwerk\Jose\Algorithm\ContentEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\KeyEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\DecryptionFailedException;
use Authwerk\Jose\Exception\JoseOperationFailedException;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\Jose\Serialization\TokenFormat;
use Authwerk\Jose\WebToken\Internal\AlgorithmMap;
use Authwerk\Jose\WebToken\Internal\KeyConverter;
use Authwerk\Jose\WebToken\WebTokenJweDecrypter;
use Authwerk\Jose\WebToken\WebTokenJweEncrypter;
use Authwerk\Jose\WebToken\WebTokenJwsSigner;
use Authwerk\Jose\WebToken\WebTokenJwsVerifier;
use Authwerk\Jose\WebToken\WebTokenKeyGenerator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(WebTokenJweEncrypter::class)]
#[CoversClass(WebTokenJweDecrypter::class)]
#[CoversClass(AlgorithmMap::class)]
#[CoversClass(KeyConverter::class)]
final class EncryptionTest extends TestCase
{
    /** @var array<string, Jwk> */
    private static array $keys = [];

    /**
     * @return iterable<string, array{KeyEncryptionAlgorithm, ContentEncryptionAlgorithm}>
     */
    public static function algorithmCombinations(): iterable
    {
        foreach (KeyEncryptionAlgorithm::cases() as $algorithm) {
            foreach (ContentEncryptionAlgorithm::cases() as $contentAlgorithm) {
                yield $algorithm->value . ' + ' . $contentAlgorithm->value => [$algorithm, $contentAlgorithm];
            }
        }
    }

    #[Test]
    #[DataProvider('algorithmCombinations')]
    public function itEncryptsAndDecryptsWithEveryCombination(KeyEncryptionAlgorithm $algorithm, ContentEncryptionAlgorithm $contentAlgorithm): void
    {
        $key = self::key($algorithm, $contentAlgorithm);
        $recipientKey = $algorithm->isSymmetric() ? $key : $key->toPublic();

        $token = (new WebTokenJweEncrypter())->encrypt('{"email":"alice@example.org"}', $recipientKey, $algorithm, $contentAlgorithm);
        $decrypted = (new WebTokenJweDecrypter())->decrypt($token, new JwkSet($key), [$algorithm], [$contentAlgorithm]);

        self::assertSame(TokenFormat::Jwe, TokenFormat::detect($token));
        self::assertSame('{"email":"alice@example.org"}', $decrypted->plaintext);
        self::assertSame($key->keyId(), $decrypted->header['kid'] ?? null);
    }

    #[Test]
    public function aTamperedCiphertextCannotBeDecrypted(): void
    {
        $key = self::key(KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm);
        $segments = explode('.', (new WebTokenJweEncrypter())->encrypt('secret', $key->toPublic(), KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm::A256Gcm));
        $segments[3] = Base64Url::encode(strrev(Base64Url::decode($segments[3])) . 'x');

        $this->expectException(DecryptionFailedException::class);

        (new WebTokenJweDecrypter())->decrypt(implode('.', $segments), new JwkSet($key), [KeyEncryptionAlgorithm::RsaOaep256], [ContentEncryptionAlgorithm::A256Gcm]);
    }

    #[Test]
    public function aJweForAnotherRecipientCannotBeDecrypted(): void
    {
        $intended = self::key(KeyEncryptionAlgorithm::EcdhEs, ContentEncryptionAlgorithm::A128Gcm);
        $other = (new WebTokenKeyGenerator())->generateEncryptionKey(KeyEncryptionAlgorithm::EcdhEs, ContentEncryptionAlgorithm::A128Gcm, (string) $intended->keyId());
        $token = (new WebTokenJweEncrypter())->encrypt('secret', $intended->toPublic(), KeyEncryptionAlgorithm::EcdhEs, ContentEncryptionAlgorithm::A128Gcm);

        $this->expectException(DecryptionFailedException::class);

        (new WebTokenJweDecrypter())->decrypt($token, new JwkSet($other), [KeyEncryptionAlgorithm::EcdhEs], [ContentEncryptionAlgorithm::A128Gcm]);
    }

    /**
     * Encrypted ID tokens are signed first, then encrypted (OpenID Connect Core 1.0, section 16.14).
     */
    #[Test]
    public function itSupportsNestedSignedThenEncryptedJwts(): void
    {
        $signingKey = (new WebTokenKeyGenerator())->generateSigningKey(SignatureAlgorithm::PS256);
        $encryptionKey = self::key(KeyEncryptionAlgorithm::RsaOaep, ContentEncryptionAlgorithm::A128CbcHs256);
        $jws = (new WebTokenJwsSigner())->sign('{"sub":"alice"}', $signingKey, SignatureAlgorithm::PS256, ['typ' => 'JWT']);

        $jwe = (new WebTokenJweEncrypter())->encrypt($jws, $encryptionKey->toPublic(), KeyEncryptionAlgorithm::RsaOaep, ContentEncryptionAlgorithm::A128CbcHs256, ['cty' => 'JWT']);
        $decrypted = (new WebTokenJweDecrypter())->decrypt($jwe, new JwkSet($encryptionKey), [KeyEncryptionAlgorithm::RsaOaep], [ContentEncryptionAlgorithm::A128CbcHs256]);
        $verified = (new WebTokenJwsVerifier())->verify($decrypted->plaintext, new JwkSet($signingKey->toPublic()), [SignatureAlgorithm::PS256]);

        self::assertTrue($decrypted->isNestedJwt());
        self::assertSame(['sub' => 'alice'], $verified->claims());
    }

    #[Test]
    public function backendFailuresAreWrapped(): void
    {
        // An EC key on a curve web-token cannot use for ECDH-ES passes the policy checks but fails in the backend.
        $brokenKey = Jwk::fromArray(['kty' => 'EC', 'crv' => 'P-256', 'x' => 'AQAB', 'y' => 'AQAB']);

        $this->expectException(JoseOperationFailedException::class);

        (new WebTokenJweEncrypter())->encrypt('secret', $brokenKey, KeyEncryptionAlgorithm::EcdhEs, ContentEncryptionAlgorithm::A256Gcm);
    }

    private static function key(KeyEncryptionAlgorithm $algorithm, ContentEncryptionAlgorithm $contentAlgorithm): Jwk
    {
        $cacheKey = $algorithm === KeyEncryptionAlgorithm::Direct ? 'dir-' . $contentAlgorithm->keySize() : $algorithm->value;

        return self::$keys[$cacheKey] ??= (new WebTokenKeyGenerator())->generateEncryptionKey($algorithm, $contentAlgorithm);
    }
}
