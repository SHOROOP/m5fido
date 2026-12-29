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

// Public metadata for the on-device account manager. No key material is
// exposed; `slot` is the stored record index used by eraseCredential().
struct CredentialSummary {
  uint32_t slot;
  std::string rpId;
  std::string userName;
  std::string displayName;
};

// Owns the device secret, the self-contained credential-ID format and the PIN
// state. All randomness, hashing and AEAD operations go through the injected
// Crypto instance so native tests can use a deterministic fake.
class CredentialStore {
 public:
  CredentialStore(crypto::Crypto& crypto, StorageBackend& backend);

  // Loads the device secret from the backend or creates it on first run.
  bool init();

  // RP-scoped self-contained ID (preferred):
  // 0x01 || version || IV(12) ||
  // AES-GCM(privateKey || rpIdHash[0..7]) || tag(16).
  // `rpIdHash` must contain at least 8 bytes (normally SHA-256(rpId)).
  util::Bytes makeCredentialId(util::ByteSpan privateKey,
                               util::ByteSpan rpIdHash);
  bool unwrapCredentialId(util::ByteSpan id, util::ByteSpan rpIdHash,
                          util::Bytes& privateKey);

  // Legacy wrappers kept for the pinned single-argument contract. No RP hash
  // is available here, so they use a fixed all-zero binding: such IDs are NOT
  // scoped to an RP. New code must use the rpIdHash-aware overloads above.
  util::Bytes makeCredentialId(util::ByteSpan privateKey);
  bool unwrapCredentialId(util::ByteSpan id, util::Bytes& privateKey);

  bool save(const CredentialRecord& record);
  enum class RecordLookup { Found, NotFound, ReadFailed };
  RecordLookup lookupByCredentialId(util::ByteSpan id,
                                    CredentialRecord& record);
  bool loadByCredentialId(util::ByteSpan id, CredentialRecord& record);
  bool findByRpId(const std::string& rpId,
                  std::vector<CredentialRecord>& records);
  bool loadRecords(std::vector<CredentialRecord>& records, bool& readFailed);

  // On-device account management. Both erase operations touch only record
  // keys and the record count; PIN state and the device secret survive.
  bool listCredentials(std::vector<CredentialSummary>& out);
  bool eraseCredential(uint32_t slot);
  bool eraseCredentials();

  bool updateSignCount(util::ByteSpan id, uint32_t signCount);

  // Counters for self-contained IDs that have no stored record. Missing key
  // reads as zero; a failed write must fail the assertion.
  bool loadLegacySignCount(util::ByteSpan id, uint32_t& signCount);
  bool updateLegacySignCount(util::ByteSpan id, uint32_t signCount);

  bool setPin(util::ByteSpan pin);
  // Returns true only for the correct PIN. A wrong PIN consumes one retry and
  // blocks PIN use after 8 failures.
  bool verifyPin(util::ByteSpan pin);
  // CTAP protocol 1 sends LEFT(SHA-256(PIN), 16), not the raw PIN. Same
  // retry/block/fail-closed semantics as verifyPin.
  bool verifyPinHashPrefix(util::ByteSpan left16);
  // True when a PIN hash blob exists in the backend, regardless of retries.
  bool pinSet() const;
  uint8_t pinRetries() const;
  bool pinBlocked() const;

  bool factoryReset();

  // Stored-record count (fail-closed on read/oversize). Public for CTAP logic.
  bool count(uint32_t& value) const;

  static const uint32_t kMaxCredentials = 25;

 private:
  bool ensureSecret();
  bool recoverPendingDelete();
  bool persistPinState();
  bool writeCount(uint32_t value);
  std::string legacyCounterKey(util::ByteSpan id) const;
  bool readRecord(uint32_t index, CredentialRecord& record);
  bool writeRecord(uint32_t index, const CredentialRecord& record);
  void registerPinFailure();
  void lockPinOnPersistenceFailure();
  // Shared verification path: `prefix` compares only the first 16 bytes of the
  // stored digest, as required by PIN/UV auth protocol 1.
  bool verifyPinHash(util::ByteSpan suppliedHash, bool prefix);

  crypto::Crypto& crypto_;
  StorageBackend& backend_;
  util::Bytes deviceSecret_;
  bool initialized_;
  uint8_t pinRetries_;
  bool pinBlocked_;
};

}  // namespace storage
