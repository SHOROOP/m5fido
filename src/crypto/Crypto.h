#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "../util/Bytes.h"

namespace crypto {

// Algorithm-agnostic cryptographic backend used by the authenticator and the
// credential storage layer. The firmware runs against the mbedTLS-backed
// implementation in src/crypto/MbedTlsCrypto.*; native unit tests exercise the
// logic through the deterministic fake in tests/support/Fakes.h.
class Crypto {
 public:
  virtual ~Crypto() = default;

  // Cryptographically secure random bytes.
  virtual util::Bytes random(size_t size) = 0;

  // SHA-256 digest of the input (32 bytes) as raw big-endian digest bytes.
  virtual util::Bytes sha256(util::ByteSpan input) = 0;

  // AES-GCM authenticated encryption. `key` is 16 or 32 bytes, `iv` is the
  // GCM nonce (12 bytes), `aad` is optional additional authenticated data and
  // `plaintext` the data to protect. Returns `ciphertext || 16-byte tag`.
  virtual util::Bytes aesGcmEncrypt(util::ByteSpan key, util::ByteSpan iv, util::ByteSpan aad, util::ByteSpan plaintext) = 0;

  // AES-GCM authenticated decryption. `ciphertext` is the value returned by
  // aesGcmEncrypt (ciphertext || tag). On success writes the plaintext to
  // `plaintext` and returns true; on failure returns false.
  virtual bool aesGcmDecrypt(util::ByteSpan key, util::ByteSpan iv, util::ByteSpan aad, util::ByteSpan ciphertext, util::Bytes& plaintext) = 0;

  // Generates an elliptic curve P-256 key pair. On success `priv` receives
  // the 32-byte big-endian private scalar and `pub` the 65-byte uncompressed
  // public key (0x04 || X || Y).
  virtual bool p256KeyPair(util::Bytes& priv, util::Bytes& pub) = 0;

  // Elliptic curve Diffie-Hellman on P-256. Computes the shared secret (the
  // x coordinate, 32 bytes) of `priv` and the peer public key `peerPub`
  // (65-byte uncompressed). Returns false on failure.
  virtual bool ecdhP256(util::ByteSpan priv, util::ByteSpan peerPub, util::Bytes& shared) = 0;

  // ECDSA on P-256 over a 32-byte SHA-256 hash. `sigDer` receives the DER
  // encoded ECDSA signature. Returns false on failure.
  virtual bool ecdsaSignP256(util::ByteSpan priv, util::ByteSpan hash32, util::Bytes& sigDer) = 0;

  // CTAP PIN/UV auth protocol 1 uses AES-256-CBC with an all-zero IV and no
  // padding: plaintext/ciphertext must be a non-empty multiple of 16 bytes.
  virtual bool aes256CbcEncrypt(util::ByteSpan key32, util::ByteSpan plaintext,
                                util::Bytes& ciphertext) = 0;
  virtual bool aes256CbcDecrypt(util::ByteSpan key32, util::ByteSpan ciphertext,
                                util::Bytes& plaintext) = 0;

  // Full 32-byte HMAC-SHA-256 digest; PIN/UV auth protocol 1 truncates it to
  // its first 16 bytes when authenticating a message.
  virtual util::Bytes hmacSha256(util::ByteSpan key, util::ByteSpan message) = 0;
};

}  // namespace crypto
