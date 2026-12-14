<?php

declare(strict_types=1);

namespace Authwerk\Jose\WebToken\Tests;

use Authwerk\Jose\WebToken\WebTokenJoseProvider;
use Authwerk\Jose\WebToken\WebTokenJweDecrypter;
use Authwerk\Jose\WebToken\WebTokenJweEncrypter;
use Authwerk\Jose\WebToken\WebTokenJwsSigner;
use Authwerk\Jose\WebToken\WebTokenJwsVerifier;
use Authwerk\Jose\WebToken\WebTokenKeyGenerator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(WebTokenJoseProvider::class)]
final class WebTokenJoseProviderTest extends TestCase
{
    #[Test]
    public function itProvidesTheWebTokenImplementations(): void
    {
        $provider = new WebTokenJoseProvider();

        self::assertInstanceOf(WebTokenJwsSigner::class, $provider->signer());
        self::assertInstanceOf(WebTokenJwsVerifier::class, $provider->verifier());
        self::assertInstanceOf(WebTokenJweEncrypter::class, $provider->encrypter());
        self::assertInstanceOf(WebTokenJweDecrypter::class, $provider->decrypter());
        self::assertInstanceOf(WebTokenKeyGenerator::class, $provider->keyGenerator());
        self::assertSame($provider->verifier(), $provider->verifier());
    }

    #[Test]
    public function aCustomKeyGeneratorCanBeInjected(): void
    {
        $generator = new WebTokenKeyGenerator(rsaKeySize: 4096);

        self::assertSame($generator, (new WebTokenJoseProvider($generator))->keyGenerator());
    }
}
