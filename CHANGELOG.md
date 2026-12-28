# Changelog

All notable changes to `sritterkh/jose-web-token` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `WebTokenJoseProvider` with signer, verifier, encrypter, decrypter and key generator based on
  web-token/jwt-library 5. "EdDSA" signatures are created with web-token's "Ed25519" implementation, which
  computes the same signature; web-token 5 no longer signs with the deprecated identifier itself.
