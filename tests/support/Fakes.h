#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "../src/crypto/Crypto.h"
#include "../src/ui/Ui.h"
#include "../src/storage/StorageBackend.h"

namespace storage {
class MemoryStorageBackend : public StorageBackend {
 public:
  bool exists(const char* key) const override {
    return key != nullptr && entries_.find(key) != entries_.end();
  }
  bool read(const char* key, util::Bytes& value) const override {
    if (key == nullptr) return false;
    const auto it = entries_.find(key);
    if (it == entries_.end()) return false;
    value = it->second;
    return true;
  }
  bool write(const char* key, util::ByteSpan value) override {
    if (key == nullptr) return false;
    entries_[key] = util::toBytes(value);
    return true;
  }
  bool erase(const char* key) override {
    return key != nullptr && entries_.erase(key) != 0;
  }
  bool eraseAll() override { entries_.clear(); return true; }
 private:
  std::map<std::string, util::Bytes> entries_;
};
}  // namespace storage

namespace crypto {

// Deterministic fake of Crypto for native unit tests. Implements the same
// contract with simple substitutes: patterned random bytes, an FNV-based hash,
// AES-GCM as XOR with a repeating key plus a derived tag, ECDH as a byte mix and
// ECDSA as the concatenation of the private scalar and the hash. Only used by
// host-side tests; the firmware uses the mbedTLS-backed implementation.
class FakeCrypto : public Crypto {
 public:
  util::Bytes random(size_t size) override {
    util::Bytes out(size, 0);
    for (size_t i = 0; i < size; ++i) {
      out[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFF);
    }
    return out;
  }

  util::Bytes sha256(util::ByteSpan input) override { return fakeSha256(input); }

  util::Bytes aesGcmEncrypt(util::ByteSpan key, util::ByteSpan iv, util::ByteSpan aad, util::ByteSpan plaintext) override {
    if (key.data == nullptr || key.size == 0 || iv.data == nullptr) {
      return util::Bytes{};
    }
    const size_t keyLen = key.size;
    const size_t streamOffset = aad.size + iv.size;
    util::Bytes ct(plaintext.size, 0);
    for (size_t i = 0; i < plaintext.size; ++i) {
      ct[i] = plaintext.data[i] ^ key.data[(i + streamOffset) % keyLen];
    }
    util::Bytes tagInput;
    tagInput.insert(tagInput.end(), key.data, key.data + key.size);
    tagInput.insert(tagInput.end(), iv.data, iv.data + iv.size);
    tagInput.insert(tagInput.end(), aad.data, aad.data + aad.size);
    tagInput.insert(tagInput.end(), ct.data(), ct.data() + ct.size());
    util::Bytes digest = fakeSha256(util::ByteSpan{tagInput.data(), tagInput.size()});
    util::Bytes tag(digest.begin(), digest.begin() + 16);
    util::Bytes out(ct);
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
  }

  bool aesGcmDecrypt(util::ByteSpan key, util::ByteSpan iv, util::ByteSpan aad, util::ByteSpan ciphertext, util::Bytes& plaintext) override {
    plaintext.clear();
    if (key.data == nullptr || key.size == 0 || iv.data == nullptr ||
        ciphertext.data == nullptr || ciphertext.size < 16) {
      return false;
    }
    const size_t ctLen = ciphertext.size - 16;
    const size_t keyLen = key.size;
    const size_t streamOffset = aad.size + iv.size;
    util::Bytes tagInput;
    tagInput.insert(tagInput.end(), key.data, key.data + key.size);
    tagInput.insert(tagInput.end(), iv.data, iv.data + iv.size);
    tagInput.insert(tagInput.end(), aad.data, aad.data + aad.size);
    tagInput.insert(tagInput.end(), ciphertext.data, ciphertext.data + ctLen);
    util::Bytes digest = fakeSha256(util::ByteSpan{tagInput.data(), tagInput.size()});
    util::Bytes expectedTag(digest.begin(), digest.begin() + 16);
    if (expectedTag != util::Bytes(ciphertext.data + ctLen, ciphertext.data + ciphertext.size)) {
      plaintext.clear();
      return false;
    }
    util::Bytes pt(ctLen, 0);
    for (size_t i = 0; i < ctLen; ++i) {
      pt[i] = ciphertext.data[i] ^ key.data[(i + streamOffset) % keyLen];
    }
    plaintext.swap(pt);
    util::secureClear(pt);
    return true;
  }

  bool p256KeyPair(util::Bytes& priv, util::Bytes& pub) override {
    priv.assign(32, 0x7B);
    pub.assign(65, 0x00);
    pub[0] = 0x04;
    for (size_t i = 0; i < 32; ++i) {
      pub[1 + i] = static_cast<uint8_t>((i * 3 + 1) & 0xFF);
      pub[33 + i] = static_cast<uint8_t>((i * 7 + 5) & 0xFF);
    }
    return true;
  }

  bool ecdhP256(util::ByteSpan priv, util::ByteSpan peerPub, util::Bytes& shared) override {
    shared.clear();
    if (priv.data == nullptr || priv.size == 0 || peerPub.data == nullptr ||
        peerPub.size == 0) {
      return false;
    }
    const size_t sharedLen = 32;
    shared.assign(sharedLen, 0);
    const size_t privLen = priv.size;
    const size_t peerLen = peerPub.size;
    for (size_t i = 0; i < sharedLen; ++i) {
      shared[i] = static_cast<uint8_t>(priv.data[i % privLen] ^ peerPub.data[i % peerLen]);
    }
    return true;
  }

  bool ecdsaSignP256(util::ByteSpan priv, util::ByteSpan hash32, util::Bytes& sigDer) override {
    sigDer.clear();
    if (priv.data == nullptr || hash32.data == nullptr) {
      return false;
    }
    util::Bytes joined;
    joined.reserve(priv.size + hash32.size);
    util::SecureClearGuard clearJoined(joined);
    joined.insert(joined.end(), priv.data, priv.data + priv.size);
    joined.insert(joined.end(), hash32.data, hash32.data + hash32.size);
    sigDer = fakeSha256(util::ByteSpan{joined.data(), joined.size()});
    return true;
  }

  // Reversible XOR stand-in with the same block-length contract as the
  // zero-IV, unpadded AES-256-CBC used by PIN/UV auth protocol 1.
  bool aes256CbcEncrypt(util::ByteSpan key32, util::ByteSpan plaintext,
                        util::Bytes& ciphertext) override {
    ciphertext.clear();
    if (!validCbcInput(key32, plaintext)) {
      return false;
    }
    ciphertext.resize(plaintext.size);
    for (size_t i = 0; i < plaintext.size; ++i) {
      ciphertext[i] = plaintext.data[i] ^ key32.data[i % key32.size];
    }
    return true;
  }

  bool aes256CbcDecrypt(util::ByteSpan key32, util::ByteSpan ciphertext,
                        util::Bytes& plaintext) override {
    plaintext.clear();
    if (!validCbcInput(key32, ciphertext)) {
      return false;
    }
    return aes256CbcEncrypt(key32, ciphertext, plaintext);
  }

  util::Bytes hmacSha256(util::ByteSpan key, util::ByteSpan message) override {
    if (key.data == nullptr || key.size == 0) {
      return util::Bytes{};
    }
    util::Bytes joined;
    joined.reserve(key.size + (message.data != nullptr ? message.size : 0));
    util::SecureClearGuard clearJoined(joined);
    joined.insert(joined.end(), key.data, key.data + key.size);
    if (message.data != nullptr && message.size > 0) {
      joined.insert(joined.end(), message.data, message.data + message.size);
    }
    return fakeSha256(util::ByteSpan{joined.data(), joined.size()});
  }

 private:
  static bool validCbcInput(util::ByteSpan key, util::ByteSpan data) {
    return key.data != nullptr && key.size == 32 && data.data != nullptr &&
           data.size > 0 && data.size % 16 == 0;
  }

  util::Bytes fakeSha256(util::ByteSpan input) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < input.size; ++i) {
      hash ^= input.data[i];
      hash *= 16777619u;
    }
    util::Bytes out(32, 0);
    uint32_t value = hash;
    for (size_t i = 0; i < out.size(); ++i) {
      value = value * 1664525u + 1013904223u;
      out[i] = static_cast<uint8_t>((value >> 24) & 0xFF);
    }
    return out;
  }
};

}  // namespace crypto

namespace ui {

// Scriptable UI for authenticator tests. Results are consumed in order; when
// the script is exhausted `defaultResult` (Approved by default) is returned so
// unrelated tests never block. Every prompt and status message is recorded.
class FakeUi : public Ui {
 public:
  // Identifies which prompt was shown last, so tests can verify that a
  // registration command used confirmRegistration() rather than one of the
  // authentication/selection entry points.
  enum class Prompt { None, Registration, Authentication, AccountSelection };

  FakeUi()
      : defaultResult(UiResult::Approved),
        selection(0),
        calls(0),
        lastPrompt(Prompt::None) {}

  void pushResult(UiResult result) { script.push_back(result); }

  UiResult confirmRegistration(const std::string& rpId,
                               const std::string& user) override {
    ++calls;
    lastPrompt = Prompt::Registration;
    lastRpId = rpId;
    lastUser = user;
    return takeResult();
  }

  UiResult confirmAuthentication(const std::string& rpId,
                                 const std::string& user) override {
    ++calls;
    lastPrompt = Prompt::Authentication;
    lastRpId = rpId;
    lastUser = user;
    return takeResult();
  }

  int selectAccount(const std::vector<std::string>& names) override {
    ++calls;
    lastPrompt = Prompt::AccountSelection;
    shownNames = names;
    lastRpId.clear();
    lastUser.clear();
    return selection;
  }

  void showStatus(const std::string& text) override {
    statuses.push_back(text);
  }

  void showIdle() override { ++idleCalls; }

  void showPairingPasskey(uint32_t passkey) override {
    passkeyVisible = true;
    lastPasskey = passkey;
    ++passkeyShows;
  }

  void clearPairingPasskey() override {
    passkeyVisible = false;
    ++passkeyClears;
  }

  UiResult defaultResult;
  int selection;
  int calls;
  Prompt lastPrompt;
  std::string lastRpId;
  std::string lastUser;
  std::vector<std::string> shownNames;
  std::vector<std::string> statuses;
  std::vector<UiResult> script;
  unsigned idleCalls = 0;
  uint32_t lastPasskey = 0;
  int passkeyShows = 0;
  int passkeyClears = 0;
  bool passkeyVisible = false;

 private:
  UiResult takeResult() {
    if (script.empty()) {
      return defaultResult;
    }
    const UiResult result = script.front();
    script.erase(script.begin());
    return result;
  }
};

}  // namespace ui
