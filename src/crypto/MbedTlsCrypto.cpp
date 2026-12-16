#include "MbedTlsCrypto.h"

#include <mbedtls/cipher.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>

#include <algorithm>
#include <cstring>

// ESP-IDF hardware random number generator (declared in esp_random.h).
extern "C" void esp_fill_random(void *buf, size_t len);

namespace crypto {
namespace {

constexpr size_t kTagLength = 16;
constexpr size_t kP256ScalarLength = 32;
constexpr size_t kP256PublicLength = 65;

// Entropy callback for mbedtls_ctr_drbg_seed(): the ESP32 ADC-backed hardware
// RNG is the entropy source, the DRBG conditions it for mbedTLS consumers.
int f_entropy(void *, unsigned char *output, size_t len) {
  esp_fill_random(output, len);
  return 0;
}

// RNG callback for ECP/ECDSA operations. p_rng must point at the seeded
// mbedtls_ctr_drbg_context owned by the MbedTlsCrypto instance.
int f_rng(void *p_rng, unsigned char *output, size_t len) {
  return mbedtls_ctr_drbg_random(static_cast<mbedtls_ctr_drbg_context *>(p_rng),
                                output, len);
}

bool validAesKey(util::ByteSpan key) {
  return key.data != nullptr &&
         (key.size == 16 || key.size == 24 || key.size == 32);
}

}  // namespace

MbedTlsCrypto::MbedTlsCrypto() : seeded_(false) {
  mbedtls_ctr_drbg_init(&ctr_drbg_);
  seeded_ = mbedtls_ctr_drbg_seed(&ctr_drbg_, f_entropy, nullptr, nullptr, 0) == 0;
}

MbedTlsCrypto::MbedTlsCrypto(NoSeedTag) : seeded_(false) {
  mbedtls_ctr_drbg_init(&ctr_drbg_);
}

MbedTlsCrypto::~MbedTlsCrypto() {
  mbedtls_ctr_drbg_free(&ctr_drbg_);
}

bool MbedTlsCrypto::reseed() {
  seeded_ = mbedtls_ctr_drbg_reseed(&ctr_drbg_, nullptr, 0) == 0;
  return seeded_;
}

util::Bytes MbedTlsCrypto::random(size_t size) {
  util::Bytes out(size, 0);
  if (size == 0) {
    return out;
  }
  if (!seeded_) {
    return util::Bytes{};
  }
  size_t done = 0;
  while (done < size) {
    const size_t chunk = std::min(
        size - done, static_cast<size_t>(MBEDTLS_CTR_DRBG_MAX_REQUEST));
    if (mbedtls_ctr_drbg_random(&ctr_drbg_, out.data() + done, chunk) != 0) {
      return util::Bytes{};
    }
    done += chunk;
  }
  return out;
}

util::Bytes MbedTlsCrypto::sha256(util::ByteSpan input) {
  const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md_info == nullptr) {
    return util::Bytes{};
  }
  util::Bytes out(32, 0);
  if (mbedtls_md(md_info, input.data, input.size, out.data()) != 0) {
    return util::Bytes{};
  }
  return out;
}

util::Bytes MbedTlsCrypto::aesGcmEncrypt(util::ByteSpan key, util::ByteSpan iv,
                                         util::ByteSpan aad,
                                         util::ByteSpan plaintext) {
  if (!validAesKey(key) || iv.data == nullptr || iv.size == 0) {
    return util::Bytes{};
  }

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);

  util::Bytes out(plaintext.size + kTagLength, 0);
  unsigned char tag[kTagLength];
  int ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key.data,
                               static_cast<unsigned int>(key.size * 8));
  if (ret == 0) {
    ret = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plaintext.size,
                                    iv.data, iv.size, aad.data, aad.size,
                                    plaintext.data, out.data(), kTagLength, tag);
    if (ret == 0) {
      std::memcpy(out.data() + plaintext.size, tag, kTagLength);
    }
  }
  mbedtls_gcm_free(&gcm);

  if (ret != 0) {
    return util::Bytes{};
  }
  return out;
}

bool MbedTlsCrypto::aesGcmDecrypt(util::ByteSpan key, util::ByteSpan iv,
                                  util::ByteSpan aad, util::ByteSpan ciphertext,
                                  util::Bytes& plaintext) {
  util::secureClear(plaintext);
  if (!validAesKey(key) || iv.data == nullptr || iv.size == 0 ||
      ciphertext.size < kTagLength) {
    return false;
  }
  const size_t ctLen = ciphertext.size - kTagLength;

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  plaintext.assign(ctLen, 0);
  int ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key.data,
                               static_cast<unsigned int>(key.size * 8));
  if (ret == 0) {
    ret = mbedtls_gcm_auth_decrypt(&gcm, ctLen, iv.data, iv.size, aad.data,
                                   aad.size, ciphertext.data + ctLen, kTagLength,
                                   ciphertext.data, plaintext.data());
  }
  mbedtls_gcm_free(&gcm);

  if (ret != 0) {
    util::secureClear(plaintext);
    return false;
  }
  return true;
}

bool MbedTlsCrypto::p256KeyPair(util::Bytes& priv, util::Bytes& pub) {
  priv.clear();
  pub.clear();
  if (!seeded_) {
    return false;
  }

  mbedtls_ecdsa_context ctx;
  mbedtls_ecdsa_init(&ctx);
  bool ok = mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1, f_rng,
                                &ctr_drbg_) == 0;

  unsigned char priv_buf[kP256ScalarLength];
  unsigned char pub_buf[kP256PublicLength];
  size_t pub_len = 0;
  if (ok) {
    ok = mbedtls_mpi_write_binary(&ctx.d, priv_buf, sizeof(priv_buf)) == 0;
  }
  if (ok) {
    ok = mbedtls_ecp_point_write_binary(&ctx.grp, &ctx.Q,
                                        MBEDTLS_ECP_PF_UNCOMPRESSED, &pub_len,
                                        pub_buf, sizeof(pub_buf)) == 0 &&
         pub_len == sizeof(pub_buf);
  }
  if (ok) {
    priv.assign(priv_buf, priv_buf + sizeof(priv_buf));
    pub.assign(pub_buf, pub_buf + pub_len);
  }
  // A failed partial write can leave key bytes too, so clear unconditionally.
  mbedtls_platform_zeroize(priv_buf, sizeof(priv_buf));
  if (ctx.d.p != nullptr) {
    mbedtls_platform_zeroize(ctx.d.p, ctx.d.n * sizeof(mbedtls_mpi_uint));
  }
  mbedtls_ecdsa_free(&ctx);
  return ok;
}

bool MbedTlsCrypto::ecdhP256(util::ByteSpan priv, util::ByteSpan peerPub,
                             util::Bytes& shared) {
  shared.clear();
  if (!seeded_ || priv.size != kP256ScalarLength ||
      peerPub.size != kP256PublicLength || priv.data == nullptr ||
      peerPub.data == nullptr) {
    return false;
  }

  mbedtls_ecp_group grp;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi d;
  mbedtls_mpi_init(&d);
  mbedtls_ecp_point peer;
  mbedtls_ecp_point_init(&peer);
  mbedtls_ecp_point shared_pt;
  mbedtls_ecp_point_init(&shared_pt);

  bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0;
  if (ok) {
    ok = mbedtls_mpi_read_binary(&d, priv.data, priv.size) == 0 &&
         mbedtls_ecp_check_privkey(&grp, &d) == 0;
  }
  if (ok) {
    ok = mbedtls_ecp_point_read_binary(&grp, &peer, peerPub.data, peerPub.size) == 0 &&
         mbedtls_ecp_check_pubkey(&grp, &peer) == 0;
  }
  if (ok) {
    ok = mbedtls_ecp_mul(&grp, &shared_pt, &d, &peer, f_rng, &ctr_drbg_) == 0 &&
         mbedtls_ecp_is_zero(&shared_pt) == 0;
  }

  unsigned char buf[kP256PublicLength];
  size_t buf_len = 0;
  if (ok) {
    ok = mbedtls_ecp_point_write_binary(&grp, &shared_pt,
                                        MBEDTLS_ECP_PF_UNCOMPRESSED, &buf_len,
                                        buf, sizeof(buf)) == 0 &&
         buf_len == sizeof(buf);
  }
  if (ok) {
    // Shared secret is the x coordinate of the resulting point (32 bytes).
    shared.assign(buf + 1, buf + 1 + kP256ScalarLength);
  }

  if (d.p != nullptr) {
    mbedtls_platform_zeroize(d.p, d.n * sizeof(mbedtls_mpi_uint));
  }
  mbedtls_platform_zeroize(buf, sizeof(buf));
  mbedtls_ecp_point_free(&shared_pt);
  mbedtls_ecp_point_free(&peer);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

bool MbedTlsCrypto::ecdsaSignP256(util::ByteSpan priv, util::ByteSpan hash32,
                                  util::Bytes& sigDer) {
  sigDer.clear();
  if (!seeded_ || priv.size != kP256ScalarLength ||
      hash32.size != kP256ScalarLength || priv.data == nullptr ||
      hash32.data == nullptr) {
    return false;
  }

  mbedtls_ecdsa_context ctx;
  mbedtls_ecdsa_init(&ctx);
  bool ok = mbedtls_ecp_group_load(&ctx.grp, MBEDTLS_ECP_DP_SECP256R1) == 0;
  if (ok) {
    ok = mbedtls_mpi_read_binary(&ctx.d, priv.data, priv.size) == 0;
  }

  unsigned char sig[MBEDTLS_ECDSA_MAX_LEN];
  size_t sig_len = 0;
  if (ok) {
    // mbedTLS 2.x signs a previously computed hash (no double hashing).
    ok = mbedtls_ecdsa_write_signature(&ctx, MBEDTLS_MD_SHA256, hash32.data,
                                       hash32.size, sig, &sig_len, f_rng,
                                       &ctr_drbg_) == 0;
  }
  if (ok) {
    sigDer.assign(sig, sig + sig_len);
  }
  if (ctx.d.p != nullptr) {
    mbedtls_platform_zeroize(ctx.d.p, ctx.d.n * sizeof(mbedtls_mpi_uint));
  }
  mbedtls_ecdsa_free(&ctx);
  return ok;
}

// PIN/UV auth protocol 1: AES-256-CBC, all-zero IV, no padding. mbedTLS keeps
// the IV inside the cipher context, so every operation gets a fresh context.
bool MbedTlsCrypto::aes256CbcEncrypt(util::ByteSpan key32,
                                     util::ByteSpan plaintext,
                                     util::Bytes& ciphertext) {
  ciphertext.clear();
  if (key32.data == nullptr || key32.size != 32 || plaintext.data == nullptr ||
      plaintext.size == 0 || plaintext.size % 16 != 0) {
    return false;
  }
  const mbedtls_cipher_info_t *info =
      mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC);
  if (info == nullptr) {
    return false;
  }
  unsigned char iv[16] = {0};
  size_t produced = 0;
  size_t finished = 0;
  ciphertext.assign(plaintext.size, 0);

  mbedtls_cipher_context_t ctx;
  mbedtls_cipher_init(&ctx);
  int ret = mbedtls_cipher_setup(&ctx, info);
  if (ret == 0) {
    ret = mbedtls_cipher_set_padding_mode(&ctx, MBEDTLS_PADDING_NONE);
  }
  if (ret == 0) {
    ret = mbedtls_cipher_setkey(&ctx, key32.data, 256, MBEDTLS_ENCRYPT);
  }
  if (ret == 0) {
    ret = mbedtls_cipher_set_iv(&ctx, iv, sizeof(iv));
  }
  if (ret == 0) {
    ret = mbedtls_cipher_reset(&ctx);
  }
  if (ret == 0) {
    ret = mbedtls_cipher_update(&ctx, plaintext.data, plaintext.size,
                                ciphertext.data(), &produced);
  }
  if (ret == 0 && produced == plaintext.size) {
    ret = mbedtls_cipher_finish(&ctx, ciphertext.data() + produced, &finished);
  }
  mbedtls_cipher_free(&ctx);

  if (ret != 0 || produced + finished != plaintext.size) {
    ciphertext.clear();
    return false;
  }
  return true;
}

bool MbedTlsCrypto::aes256CbcDecrypt(util::ByteSpan key32,
                                     util::ByteSpan ciphertext,
                                     util::Bytes& plaintext) {
  util::secureClear(plaintext);
  if (key32.data == nullptr || key32.size != 32 || ciphertext.data == nullptr ||
      ciphertext.size == 0 || ciphertext.size % 16 != 0) {
    return false;
  }
  const mbedtls_cipher_info_t *info =
      mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC);
  if (info == nullptr) {
    return false;
  }
  unsigned char iv[16] = {0};
  size_t produced = 0;
  size_t finished = 0;
  plaintext.assign(ciphertext.size, 0);

  mbedtls_cipher_context_t ctx;
  mbedtls_cipher_init(&ctx);
  int ret = mbedtls_cipher_setup(&ctx, info);
  if (ret == 0) {
    ret = mbedtls_cipher_set_padding_mode(&ctx, MBEDTLS_PADDING_NONE);
  }
  if (ret == 0) {
    ret = mbedtls_cipher_setkey(&ctx, key32.data, 256, MBEDTLS_DECRYPT);
  }
  if (ret == 0) {
    ret = mbedtls_cipher_set_iv(&ctx, iv, sizeof(iv));
  }
  if (ret == 0) {
    ret = mbedtls_cipher_reset(&ctx);
  }
  if (ret == 0) {
    ret = mbedtls_cipher_update(&ctx, ciphertext.data, ciphertext.size,
                                plaintext.data(), &produced);
  }
  if (ret == 0 && produced == ciphertext.size) {
    ret = mbedtls_cipher_finish(&ctx, plaintext.data() + produced, &finished);
  }
  mbedtls_cipher_free(&ctx);

  if (ret != 0 || produced + finished != ciphertext.size) {
    util::secureClear(plaintext);
    return false;
  }
  return true;
}

util::Bytes MbedTlsCrypto::hmacSha256(util::ByteSpan key,
                                      util::ByteSpan message) {
  const mbedtls_md_info_t *md_info =
      mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md_info == nullptr || key.data == nullptr || key.size == 0) {
    return util::Bytes{};
  }
  util::Bytes digest(32, 0);
  if (mbedtls_md_hmac(md_info, key.data, key.size, message.data, message.size,
                      digest.data()) != 0) {
    return util::Bytes{};
  }
  return digest;
}

}  // namespace crypto
