<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken\Tests;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\Jose\WebToken\WebTokenJweDecrypter;
use Sritterkh\Jose\WebToken\WebTokenJweEncrypter;
use Sritterkh\Jose\WebToken\WebTokenJwsSigner;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;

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

        self::assertSame($generator, new WebTokenJoseProvider($generator)->keyGenerator());
    }
}
