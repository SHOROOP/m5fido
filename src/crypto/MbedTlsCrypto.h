#pragma once

#include <cstddef>

#include <mbedtls/ctr_drbg.h>

#include "Crypto.h"

namespace crypto {

// mbedTLS-backed implementation of Crypto for the ESP32 firmware. Wraps the
// mbedTLS 2.x API (ECDSA/ECDH on P-256, AES-GCM, SHA-256) shipped with the
// Arduino ESP32 core 2.0.x. Not compiled into native tests.
class MbedTlsCrypto : public Crypto {
 public:
  MbedTlsCrypto();
  struct NoSeedTag {};
  explicit MbedTlsCrypto(NoSeedTag);
  ~MbedTlsCrypto() override;

  MbedTlsCrypto(const MbedTlsCrypto&) = delete;
  MbedTlsCrypto& operator=(const MbedTlsCrypto&) = delete;

  util::Bytes random(size_t size) override;
  bool reseed();
  util::Bytes sha256(util::ByteSpan input) override;
  util::Bytes aesGcmEncrypt(util::ByteSpan key, util::ByteSpan iv, util::ByteSpan aad, util::ByteSpan plaintext) override;
  bool aesGcmDecrypt(util::ByteSpan key, util::ByteSpan iv, util::ByteSpan aad, util::ByteSpan ciphertext, util::Bytes& plaintext) override;
  bool p256KeyPair(util::Bytes& priv, util::Bytes& pub) override;
  bool ecdhP256(util::ByteSpan priv, util::ByteSpan peerPub, util::Bytes& shared) override;
  bool ecdsaSignP256(util::ByteSpan priv, util::ByteSpan hash32, util::Bytes& sigDer) override;
  bool aes256CbcEncrypt(util::ByteSpan key32, util::ByteSpan plaintext,
                        util::Bytes& ciphertext) override;
  bool aes256CbcDecrypt(util::ByteSpan key32, util::ByteSpan ciphertext,
                        util::Bytes& plaintext) override;
  util::Bytes hmacSha256(util::ByteSpan key, util::ByteSpan message) override;

 private:
  mbedtls_ctr_drbg_context ctr_drbg_;
  bool seeded_;
};

}  // namespace crypto
