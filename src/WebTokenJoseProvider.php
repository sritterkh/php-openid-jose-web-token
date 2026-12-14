<?php

declare(strict_types=1);

namespace Authwerk\Jose\WebToken;

use Authwerk\Jose\JoseProvider;
use Authwerk\Jose\Jwe\JweDecrypter;
use Authwerk\Jose\Jwe\JweEncrypter;
use Authwerk\Jose\Jwk\KeyGenerator;
use Authwerk\Jose\Jws\JwsSigner;
use Authwerk\Jose\Jws\JwsVerifier;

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
