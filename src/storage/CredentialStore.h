#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "../crypto/Crypto.h"
#include "../util/Bytes.h"
#include "StorageBackend.h"

namespace storage {

// A resident credential as persisted by the store. `privateKey` is the raw
// 32-byte P-256 scalar; the stored representation encrypts it with the device
// secret.
struct CredentialRecord {
  util::Bytes credentialId;
  util::Bytes privateKey;
  std::string rpId;
  std::string userName;
  std::string userDisplayName;
  util::Bytes userId;
  uint32_t signCount;
  bool discoverable;

  CredentialRecord() : signCount(0), discoverable(false) {}
};

// Owns the device secret, the self-contained credential-ID format and the PIN
// state. All randomness, hashing and AEAD operations go through the injected
// Crypto instance so native tests can use a deterministic fake.
class CredentialStore {
 public:
  CredentialStore(crypto::Crypto& crypto, StorageBackend& backend);

  // Loads the device secret from the backend or creates it on first run.
  bool init();

  // Self-contained ID: 0x01 || version || IV(12) ||
  // AES-GCM(privateKey || binding(8)) || tag(16).
  util::Bytes makeCredentialId(util::ByteSpan privateKey);
  bool unwrapCredentialId(util::ByteSpan id, util::Bytes& privateKey);

  bool save(const CredentialRecord& record);
  bool loadByCredentialId(util::ByteSpan id, CredentialRecord& record);
  bool findByRpId(const std::string& rpId,
                  std::vector<CredentialRecord>& records);
  bool updateSignCount(util::ByteSpan id, uint32_t signCount);

  bool setPin(util::ByteSpan pin);
  // Returns true only for the correct PIN. A wrong PIN consumes one retry and
  // blocks PIN use after 8 failures.
  bool verifyPin(util::ByteSpan pin);
  uint8_t pinRetries() const;
  bool pinBlocked() const;

  bool factoryReset();

  static const uint32_t kMaxCredentials = 25;

 private:
  bool ensureSecret();
  bool persistPinState();
  bool count(uint32_t& value) const;
  bool writeCount(uint32_t value);
  bool readRecord(uint32_t index, CredentialRecord& record);
  bool writeRecord(uint32_t index, const CredentialRecord& record);
  void registerPinFailure();

  crypto::Crypto& crypto_;
  StorageBackend& backend_;
  util::Bytes deviceSecret_;
  bool initialized_;
  uint8_t pinRetries_;
  bool pinBlocked_;
};

}  // namespace storage
