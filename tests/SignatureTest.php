<?php

declare(strict_types=1);

namespace Authwerk\Jose\WebToken\Tests;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\KeyNotFoundException;
use Authwerk\Jose\Exception\SignatureVerificationFailedException;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\Jose\Jwk\KeyType;
use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\Jose\WebToken\Internal\AlgorithmMap;
use Authwerk\Jose\WebToken\Internal\KeyConverter;
use Authwerk\Jose\WebToken\WebTokenJwsSigner;
use Authwerk\Jose\WebToken\WebTokenJwsVerifier;
use Authwerk\Jose\WebToken\WebTokenKeyGenerator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(WebTokenJwsSigner::class)]
#[CoversClass(WebTokenJwsVerifier::class)]
#[CoversClass(AlgorithmMap::class)]
#[CoversClass(KeyConverter::class)]
final class SignatureTest extends TestCase
{
    /** RFC 7515, appendix A.3. */
    private const RFC7515_ES256_KEY = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
        'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
        'd' => 'jpsQnnGQmL-YBIffH1136cLvNs1ZBEyWjQUAE6WzGvs',
    ];
    private const RFC7515_ES256_JWS = 'eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q';

    /** RFC 8037, appendix A.1 and A.4. */
    private const RFC8037_ED25519_KEY = [
        'kty' => 'OKP',
        'crv' => 'Ed25519',
        'd' => 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
        'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    ];
    private const RFC8037_ED25519_JWS = 'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg';

    /** RFC 7515, appendix A.1. */
    private const RFC7515_HS256_KEY = [
        'kty' => 'oct',
        'k' => 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow',
    ];
    private const RFC7515_HS256_JWS = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    /** @var array<string, Jwk> generated keys, shared across tests because RSA key generation is slow */
    private static array $keys = [];

    #[Test]
    public function itVerifiesTheRfc7515Es256Example(): void
    {
        $key = Jwk::fromArray(self::RFC7515_ES256_KEY)->toPublic();

        $verified = (new WebTokenJwsVerifier())->verify(self::RFC7515_ES256_JWS, new JwkSet($key), [SignatureAlgorithm::ES256]);

        self::assertSame('joe', $verified->claims()['iss']);
    }

    #[Test]
    public function itVerifiesTheRfc7515Hs256Example(): void
    {
        $verified = (new WebTokenJwsVerifier())->verify(self::RFC7515_HS256_JWS, new JwkSet(Jwk::fromArray(self::RFC7515_HS256_KEY)), [SignatureAlgorithm::HS256]);

        self::assertSame(1300819380, $verified->claims()['exp']);
    }

    #[Test]
    public function itReproducesTheDeterministicRfc8037Ed25519Signature(): void
    {
        $key = Jwk::fromArray(self::RFC8037_ED25519_KEY);

        $token = (new WebTokenJwsSigner())->sign('Example of Ed25519 signing', $key, SignatureAlgorithm::EdDSA);
        $verified = (new WebTokenJwsVerifier())->verify(self::RFC8037_ED25519_JWS, new JwkSet($key->toPublic()), [SignatureAlgorithm::EdDSA]);

        self::assertSame(self::RFC8037_ED25519_JWS, $token);
        self::assertSame('Example of Ed25519 signing', $verified->payload);
    }

    /**
     * @return iterable<string, array{SignatureAlgorithm}>
     */
    public static function algorithms(): iterable
    {
        foreach (SignatureAlgorithm::cases() as $algorithm) {
            yield $algorithm->value => [$algorithm];
        }
    }

    #[Test]
    #[DataProvider('algorithms')]
    public function itSignsAndVerifiesWithEveryAlgorithm(SignatureAlgorithm $algorithm): void
    {
        $key = self::key($algorithm);
        $verificationKey = $algorithm->isSymmetric() ? $key : $key->toPublic();

        $token = (new WebTokenJwsSigner())->sign('{"sub":"alice"}', $key, $algorithm, ['typ' => 'JWT']);
        $verified = (new WebTokenJwsVerifier())->verify($token, new JwkSet($verificationKey), [$algorithm]);

        self::assertSame(['sub' => 'alice'], $verified->claims());
        self::assertSame($key->keyId(), $verified->header['kid'] ?? null);
        self::assertSame($algorithm, $verified->algorithm);
    }

    #[Test]
    #[DataProvider('algorithms')]
    public function aTamperedPayloadIsRejectedForEveryAlgorithm(SignatureAlgorithm $algorithm): void
    {
        $key = self::key($algorithm);
        [$header, , $signature] = explode('.', (new WebTokenJwsSigner())->sign('{"admin":false}', $key, $algorithm));
        $tampered = $header . '.' . Base64Url::encode('{"admin":true}') . '.' . $signature;

        $this->expectException(SignatureVerificationFailedException::class);

        (new WebTokenJwsVerifier())->verify($tampered, new JwkSet($algorithm->isSymmetric() ? $key : $key->toPublic()), [$algorithm]);
    }

    #[Test]
    public function aSignatureOfAnotherKeyIsRejected(): void
    {
        $token = (new WebTokenJwsSigner())->sign('{}', self::key(SignatureAlgorithm::ES256), SignatureAlgorithm::ES256, ['kid' => 'k']);
        $otherKey = (new WebTokenKeyGenerator())->generateSigningKey(SignatureAlgorithm::ES256, 'k');

        $this->expectException(SignatureVerificationFailedException::class);

        (new WebTokenJwsVerifier())->verify($token, new JwkSet($otherKey->toPublic()), [SignatureAlgorithm::ES256]);
    }

    #[Test]
    public function malformedSignaturesAreVerificationFailuresNotErrors(): void
    {
        $token = (new WebTokenJwsSigner())->sign('{}', self::key(SignatureAlgorithm::ES256), SignatureAlgorithm::ES256);
        $truncated = substr($token, 0, (int) strrpos($token, '.')) . '.' . Base64Url::encode('short');

        $this->expectException(SignatureVerificationFailedException::class);

        (new WebTokenJwsVerifier())->verify($truncated, new JwkSet(self::key(SignatureAlgorithm::ES256)->toPublic()), [SignatureAlgorithm::ES256]);
    }

    /**
     * The classic algorithm confusion attack: an attacker signs with HS256 using the server's RSA public key as
     * HMAC secret. The RSA key must never be considered for HMAC.
     */
    #[Test]
    public function itIsNotVulnerableToAlgorithmConfusion(): void
    {
        $rsaPublic = self::key(SignatureAlgorithm::RS256)->toPublic();
        $publicKeyAsSecret = Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode((string) $rsaPublic->decodedMember('n'))]);
        $forged = (new WebTokenJwsSigner())->sign('{"admin":true}', $publicKeyAsSecret, SignatureAlgorithm::HS256);

        $this->expectException(KeyNotFoundException::class);

        (new WebTokenJwsVerifier())->verify($forged, new JwkSet($rsaPublic), [SignatureAlgorithm::RS256, SignatureAlgorithm::HS256]);
    }

    private static function key(SignatureAlgorithm $algorithm): Jwk
    {
        if ($algorithm->keyType() === KeyType::Rsa) {
            // All RSA algorithms share one key without an "alg" restriction to keep the suite fast.
            return self::$keys['RSA'] ??= Jwk::fromArray(array_diff_key(
                (new WebTokenKeyGenerator())->generateSigningKey(SignatureAlgorithm::RS256)->toArray(),
                ['alg' => true],
            ));
        }

        return self::$keys[$algorithm->value] ??= (new WebTokenKeyGenerator())->generateSigningKey($algorithm);
    }
}
