<?php

declare(strict_types=1);

namespace Sritterkh\Jose\WebToken\Internal;

use Jose\Component\Encryption\Algorithm\ContentEncryption;
use Jose\Component\Encryption\Algorithm\ContentEncryptionAlgorithm as WebTokenContentEncryptionAlgorithm;
use Jose\Component\Encryption\Algorithm\KeyEncryption;
use Jose\Component\Encryption\Algorithm\KeyEncryptionAlgorithm as WebTokenKeyEncryptionAlgorithm;
use Jose\Component\Signature\Algorithm;
use Jose\Component\Signature\Algorithm\MacAlgorithm;
use Jose\Component\Signature\Algorithm\SignatureAlgorithm as WebTokenSignatureAlgorithm;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;

/**
 * Maps the algorithm enums of sritterkh/jose to web-token algorithm implementations.
 *
 * Only algorithms listed in these enums can ever be instantiated, so "none", "RSA1_5" and PBES2 are
 * unreachable through this adapter.
 *
 * @internal
 */
final class AlgorithmMap
{
    private function __construct() {}

    public static function signature(SignatureAlgorithm $algorithm): WebTokenSignatureAlgorithm|MacAlgorithm
    {
        return match ($algorithm) {
            SignatureAlgorithm::RS256 => new Algorithm\RS256(),
            SignatureAlgorithm::RS384 => new Algorithm\RS384(),
            SignatureAlgorithm::RS512 => new Algorithm\RS512(),
            SignatureAlgorithm::PS256 => new Algorithm\PS256(),
            SignatureAlgorithm::PS384 => new Algorithm\PS384(),
            SignatureAlgorithm::PS512 => new Algorithm\PS512(),
            SignatureAlgorithm::ES256 => new Algorithm\ES256(),
            SignatureAlgorithm::ES384 => new Algorithm\ES384(),
            SignatureAlgorithm::ES512 => new Algorithm\ES512(),
            SignatureAlgorithm::EdDSA => new Algorithm\EdDSA(),
            SignatureAlgorithm::Ed25519 => new Algorithm\Ed25519(),
            SignatureAlgorithm::HS256 => new Algorithm\HS256(),
            SignatureAlgorithm::HS384 => new Algorithm\HS384(),
            SignatureAlgorithm::HS512 => new Algorithm\HS512(),
        };
    }

    /**
     * The implementation that creates signatures. web-token refuses to sign with the polymorphic "EdDSA" since 5.0
     * (RFC 9864 deprecates the identifier); for Ed25519 keys, its signature is exactly that of "Ed25519", so tokens
     * for servers that only know "EdDSA" can still be issued.
     */
    public static function signing(SignatureAlgorithm $algorithm): WebTokenSignatureAlgorithm|MacAlgorithm
    {
        return $algorithm === SignatureAlgorithm::EdDSA ? new Algorithm\Ed25519() : self::signature($algorithm);
    }

    public static function keyEncryption(KeyEncryptionAlgorithm $algorithm): WebTokenKeyEncryptionAlgorithm
    {
        return match ($algorithm) {
            KeyEncryptionAlgorithm::RsaOaep => new KeyEncryption\RSAOAEP(),
            KeyEncryptionAlgorithm::RsaOaep256 => new KeyEncryption\RSAOAEP256(),
            KeyEncryptionAlgorithm::EcdhEs => new KeyEncryption\ECDHES(),
            KeyEncryptionAlgorithm::EcdhEsA128Kw => new KeyEncryption\ECDHESA128KW(),
            KeyEncryptionAlgorithm::EcdhEsA192Kw => new KeyEncryption\ECDHESA192KW(),
            KeyEncryptionAlgorithm::EcdhEsA256Kw => new KeyEncryption\ECDHESA256KW(),
            KeyEncryptionAlgorithm::A128Kw => new KeyEncryption\A128KW(),
            KeyEncryptionAlgorithm::A192Kw => new KeyEncryption\A192KW(),
            KeyEncryptionAlgorithm::A256Kw => new KeyEncryption\A256KW(),
            KeyEncryptionAlgorithm::A128GcmKw => new KeyEncryption\A128GCMKW(),
            KeyEncryptionAlgorithm::A192GcmKw => new KeyEncryption\A192GCMKW(),
            KeyEncryptionAlgorithm::A256GcmKw => new KeyEncryption\A256GCMKW(),
            KeyEncryptionAlgorithm::Direct => new KeyEncryption\Dir(),
        };
    }

    public static function contentEncryption(ContentEncryptionAlgorithm $algorithm): WebTokenContentEncryptionAlgorithm
    {
        return match ($algorithm) {
            ContentEncryptionAlgorithm::A128CbcHs256 => new ContentEncryption\A128CBCHS256(),
            ContentEncryptionAlgorithm::A192CbcHs384 => new ContentEncryption\A192CBCHS384(),
            ContentEncryptionAlgorithm::A256CbcHs512 => new ContentEncryption\A256CBCHS512(),
            ContentEncryptionAlgorithm::A128Gcm => new ContentEncryption\A128GCM(),
            ContentEncryptionAlgorithm::A192Gcm => new ContentEncryption\A192GCM(),
            ContentEncryptionAlgorithm::A256Gcm => new ContentEncryption\A256GCM(),
        };
    }
}
