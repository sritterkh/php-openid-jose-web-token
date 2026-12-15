<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken;

use Sritterkh\Jose\JoseProvider;
use Sritterkh\Jose\Jwe\JweDecrypter;
use Sritterkh\Jose\Jwe\JweEncrypter;
use Sritterkh\Jose\Jwk\KeyGenerator;
use Sritterkh\Jose\Jws\JwsSigner;
use Sritterkh\Jose\Jws\JwsVerifier;

/**
 * {@see JoseProvider} backed by web-token/jwt-library. Stateless and safe to share between clients.
 */
final class WebTokenJoseProvider implements JoseProvider
{
    private readonly JwsSigner $signer;
    private readonly JwsVerifier $verifier;
    private readonly JweEncrypter $encrypter;
    private readonly JweDecrypter $decrypter;

    public function __construct(
        private readonly KeyGenerator $keyGenerator = new WebTokenKeyGenerator(),
    ) {
        $this->signer = new WebTokenJwsSigner();
        $this->verifier = new WebTokenJwsVerifier();
        $this->encrypter = new WebTokenJweEncrypter();
        $this->decrypter = new WebTokenJweDecrypter();
    }

    public function signer(): JwsSigner
    {
        return $this->signer;
    }

    public function verifier(): JwsVerifier
    {
        return $this->verifier;
    }

    public function encrypter(): JweEncrypter
    {
        return $this->encrypter;
    }

    public function decrypter(): JweDecrypter
    {
        return $this->decrypter;
    }

    public function keyGenerator(): KeyGenerator
    {
        return $this->keyGenerator;
    }
}
