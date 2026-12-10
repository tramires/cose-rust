# Changelog

## 0.4.0

### Breaking

- Key material is validated at `key()`: an invalid component, or a multi-prime RSA private key (unsupported), now fails there even if the operation would not use it.

### Fixed

- ECDH rejects curves outside RFC 9053 (P-256/384/521, X25519, X448).

### Changed

- Asymmetric keys are built once per `CoseKey` and reused, speeding up every asymmetric operation with a reused key.

## 0.3.0

### Breaking

- Own CBOR module (replaces `cbor-codec`): `CoseError::Encode / Decode` -> `CoseError::Cbor(CborError)`.
- Error field `CoseField::Signer` -> `CoseField::Agent`.
- `add_agent` returns `()`; agents are checked in `secure_content`.

### Added

- `CoseMessage::agents_mut()`.

### Fixed

- `x5chain / x5chain_sender` with intermediates; chains may omit the root (RFC 9360).
- No panics on malformed CBOR.
- Key curve must match the algorithm (e.g. ES256K: secp256k1).
- `init_decoder(Some(..))` requires the message's content to be `null`.
- Stricter COSE structure validation.
- Indefinite length CBOR rejected with `CborError::Unsupported`.
- Text alg `EDDSA` -> `EdDSA`.
- `null` accepted as PartyU/V nonce and booleans rejected.

### Changed

- `kid` as text string accepted on decode.
- Edition 2021.

## 0.2.1

- Counter signatures require `secure_content` first.
- Counter methods: same parameter order on messages and agents (`(i, external_aad)`).

## 0.2.0

Rewrite of the API; see documentation for current usage.
