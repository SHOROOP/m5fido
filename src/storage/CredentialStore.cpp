#include "CredentialStore.h"

namespace storage {
namespace {

const char kSecretKey[] = "dev_secret";
const char kCountKey[] = "cred_count";
const char kPinKey[] = "pin_hash";
const char kPinStateKey[] = "pin_state";
// Mirrored state: `init()` takes the stricter of the two copies, so a failure
// to write the primary key cannot silently restore a more permissive state.
const char kPinStateMirrorKey[] = "pin_state_mirror";
const char kRecordPrefix[] = "cred_";
const char kDeleteRecoveryKey[] = "delete_recovery";

// Device secret and AES-GCM parameters for self-contained credential IDs.
const uint8_t kIdMarker = 0x01;
const uint8_t kIdVersion = 0x01;
const size_t kDeviceSecretSize = 32;
const size_t kIvSize = 12;
const size_t kTagSize = 16;
const size_t kBindingSize = 8;
const size_t kIdHeaderSize = 2 + kIvSize;
// The legacy single-argument overloads cannot scope an ID to an RP; they use
// an explicit all-zero binding instead of pretending to derive one from the
// (already AEAD-protected) private key.
const uint8_t kLegacyBinding[kBindingSize] = {0};

const uint8_t kRecordFormat = 0x01;
const uint8_t kPinAad[] = {'p', 'i', 'n'};
const uint8_t kInitialPinRetries = 8;

util::ByteSpan spanOf(const util::Bytes& bytes) {
  return util::ByteSpan(bytes.data(), bytes.size());
}

util::ByteSpan spanOf(const uint8_t* data, size_t size) {
  return util::ByteSpan(data, size);
}

util::ByteSpan spanOf(const std::string& text) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text.data()),
                        text.size());
}

util::Bytes u32ToBytes(uint32_t value) {
  util::Bytes out(4, 0);
  for (size_t i = 0; i < 4; ++i) {
    out[3 - i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFF);
  }
  return out;
}

bool bytesToU32(util::ByteSpan input, uint32_t& value) {
  if (input.data == nullptr || input.size != 4) {
    return false;
  }
  value = 0;
  for (size_t i = 0; i < 4; ++i) {
    value = (value << 8) | input.data[i];
  }
  return true;
}

std::string recordKey(uint32_t index) {
  return std::string(kRecordPrefix) + std::to_string(index);
}

// Length-prefixed fields keep the record encoding independent of CBOR, so
// CredentialStore.cpp stays self-contained in both native and firmware builds.
void appendField(util::Bytes& out, const uint8_t* data, size_t size) {
  for (size_t i = 0; i < 4; ++i) {
    out.push_back(static_cast<uint8_t>((size >> (24 - 8 * i)) & 0xFF));
  }
  if (size > 0 && data != nullptr) {
    out.insert(out.end(), data, data + size);
  }
}

void appendText(util::Bytes& out, const std::string& text) {
  appendField(out, reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

bool readField(const util::Bytes& in, size_t& offset, util::Bytes* bytes,
               std::string* text) {
  if (offset > in.size() || in.size() - offset < 4) {
    return false;
  }
  size_t length = 0;
  for (size_t i = 0; i < 4; ++i) {
    length = (length << 8) | in[offset + i];
  }
  offset += 4;
  if (in.size() - offset < length) {
    return false;
  }
  if (bytes != nullptr) {
    bytes->assign(in.begin() + offset, in.begin() + offset + length);
  }
  if (text != nullptr) {
    text->assign(reinterpret_cast<const char*>(in.data() + offset), length);
  }
  offset += length;
  return true;
}

util::Bytes serializeRecord(const CredentialRecord& record, util::ByteSpan iv,
                            util::ByteSpan encryptedKey) {
  util::Bytes out;
  out.push_back(kRecordFormat);
  const util::Bytes signCount = u32ToBytes(record.signCount);
  out.insert(out.end(), signCount.begin(), signCount.end());
  out.push_back(record.discoverable ? 1 : 0);
  appendText(out, record.rpId);
  appendText(out, record.userName);
  appendText(out, record.userDisplayName);
  appendField(out, record.userId.data(), record.userId.size());
  appendField(out, record.credentialId.data(), record.credentialId.size());
  appendField(out, iv.data, iv.size);
  appendField(out, encryptedKey.data, encryptedKey.size);
  return out;
}

bool deserializeRecord(util::ByteSpan blob, CredentialRecord& record,
                       util::Bytes& iv, util::Bytes& encryptedKey) {
  if (blob.data == nullptr || blob.size < 6 || blob.data[0] != kRecordFormat) {
    return false;
  }
  const util::Bytes in(blob.data, blob.data + blob.size);
  size_t offset = 1;
  uint32_t signCount = 0;
  for (size_t i = 0; i < 4; ++i) {
    signCount = (signCount << 8) | in[offset + i];
  }
  offset += 4;
  const bool discoverable = in[offset] != 0;
  ++offset;

  std::string rpId;
  std::string userName;
  std::string userDisplayName;
  util::Bytes userId;
  util::Bytes credentialId;
  if (!readField(in, offset, nullptr, &rpId) ||
      !readField(in, offset, nullptr, &userName) ||
      !readField(in, offset, nullptr, &userDisplayName) ||
      !readField(in, offset, &userId, nullptr) ||
      !readField(in, offset, &credentialId, nullptr) ||
      !readField(in, offset, &iv, nullptr) ||
      !readField(in, offset, &encryptedKey, nullptr)) {
    return false;
  }
  if (iv.empty() || encryptedKey.empty()) {
    return false;
  }

  record.rpId = rpId;
  record.userName = userName;
  record.userDisplayName = userDisplayName;
  record.userId = userId;
  record.credentialId = credentialId;
  record.signCount = signCount;
  record.discoverable = discoverable;
  return true;
}

}  // namespace

CredentialStore::CredentialStore(crypto::Crypto& crypto, StorageBackend& backend)
    : crypto_(crypto), backend_(backend), initialized_(false),
      pinRetries_(kInitialPinRetries), pinBlocked_(false) {}

bool CredentialStore::init() {
  util::Bytes stored;
  if (backend_.read(kSecretKey, stored)) {
    // `read()` cannot distinguish "absent" from an I/O error, so a corrupt or
    // wrong-length secret must never be silently replaced with a fresh one.
    if (stored.size() != kDeviceSecretSize) {
      return false;
    }
    deviceSecret_ = stored;
  } else {
    // A missing secret on a device that already holds PIN or credentials is
    // data loss, not a first run: refuse to start instead of minting a secret
    // that cannot decrypt the existing records.
    uint32_t credentialCount = 0;
    if (!count(credentialCount) || credentialCount > 0 || pinSet()) {
      return false;
    }
    deviceSecret_ = crypto_.random(kDeviceSecretSize);
    if (deviceSecret_.size() != kDeviceSecretSize ||
        !backend_.write(kSecretKey, spanOf(deviceSecret_))) {
      util::secureClear(deviceSecret_);
      return false;
    }
  }
  initialized_ = true;

  pinRetries_ = kInitialPinRetries;
  pinBlocked_ = false;
  const char* stateKeys[] = {kPinStateKey, kPinStateMirrorKey};
  for (size_t i = 0; i < 2; ++i) {
    util::Bytes state;
    if (!backend_.exists(stateKeys[i])) {
      continue;
    }
    if (!backend_.read(stateKeys[i], state) || state.size() < 2) {
      // A present but truncated/unreadable copy must not fall back to the
      // permissive defaults; lock rather than revive a blocked device.
      lockPinOnPersistenceFailure();
      break;
    }
    const uint8_t retries =
        state[0] > kInitialPinRetries ? kInitialPinRetries : state[0];
    if (retries < pinRetries_) {
      pinRetries_ = retries;
    }
    // retries == 0 means blocked even if the flag byte is stale or corrupt.
    if (retries == 0 || state[1] != 0) {
      pinBlocked_ = true;
    }
  }
  return recoverPendingDelete();
}

bool CredentialStore::recoverPendingDelete() {
  if (!backend_.exists(kDeleteRecoveryKey)) return true;
  util::Bytes marker;
  if (!backend_.read(kDeleteRecoveryKey, marker) || marker.empty()) return false;
  if (marker[0] == 1) {
    for (uint32_t i = 0; i < kMaxCredentials; ++i) {
      const std::string key = recordKey(i);
      if (backend_.exists(key.c_str()) && !backend_.erase(key.c_str())) {
        return false;
      }
    }
    if (!writeCount(0)) return false;
  } else if (marker[0] == 2 && (marker.size() == 9 || marker.size() == 10)) {
    const uint8_t phase = marker.size() == 10 ? marker[1] : 0;
    const size_t base = marker.size() == 10 ? 2 : 1;
    uint32_t slot = 0;
    uint32_t last = 0;
    for (size_t i = 0; i < 4; ++i) {
      slot = (slot << 8) | marker[base + i];
      last = (last << 8) | marker[base + 4 + i];
    }
    if (phase == 0) {
      if (slot != last) {
        CredentialRecord moved;
        if (!readRecord(last, moved) || !writeRecord(slot, moved)) {
          util::secureClear(moved.privateKey);
          return false;
        }
        util::secureClear(moved.privateKey);
      }
      marker.resize(10);
      marker[1] = 1;
      if (!backend_.write(kDeleteRecoveryKey, spanOf(marker))) return false;
    }
    if (marker[1] == 1) {
      if (!writeCount(last)) return false;
      marker[1] = 2;
      if (!backend_.write(kDeleteRecoveryKey, spanOf(marker))) return false;
    }
    if (marker[1] == 2) {
      const std::string key = recordKey(last);
      if (backend_.exists(key.c_str()) && !backend_.erase(key.c_str())) return false;
    }
  } else {
    return false;
  }
  return backend_.erase(kDeleteRecoveryKey);
}

bool CredentialStore::ensureSecret() {
  return initialized_ ? true : init();
}

util::Bytes CredentialStore::makeCredentialId(util::ByteSpan privateKey,
                                              util::ByteSpan rpIdHash) {
  util::Bytes result;
  if (!ensureSecret() || privateKey.data == nullptr || privateKey.size == 0 ||
      rpIdHash.data == nullptr || rpIdHash.size < kBindingSize) {
    return result;
  }

  const util::Bytes iv = crypto_.random(kIvSize);
  if (iv.size() != kIvSize) {
    return result;
  }

  util::Bytes plaintext;
  plaintext.reserve(privateKey.size + kBindingSize);
  util::SecureClearGuard clearPlaintext(plaintext);
  plaintext.insert(plaintext.end(), privateKey.data,
                   privateKey.data + privateKey.size);
  plaintext.insert(plaintext.end(), rpIdHash.data,
                   rpIdHash.data + kBindingSize);
  const util::Bytes header = {kIdMarker, kIdVersion};
  const util::Bytes sealed = crypto_.aesGcmEncrypt(
      spanOf(deviceSecret_), spanOf(iv), spanOf(header), spanOf(plaintext));
  if (sealed.size() != plaintext.size() + kTagSize) {
    return result;
  }

  result.insert(result.end(), header.begin(), header.end());
  result.insert(result.end(), iv.begin(), iv.end());
  result.insert(result.end(), sealed.begin(), sealed.end());
  return result;
}

util::Bytes CredentialStore::makeCredentialId(util::ByteSpan privateKey) {
  return makeCredentialId(privateKey,
                          util::ByteSpan(kLegacyBinding, kBindingSize));
}

bool CredentialStore::unwrapCredentialId(util::ByteSpan id,
                                         util::ByteSpan rpIdHash,
                                         util::Bytes& privateKey) {
  privateKey.clear();
  if (!ensureSecret() || rpIdHash.data == nullptr ||
      rpIdHash.size < kBindingSize || id.data == nullptr ||
      id.size < kIdHeaderSize + kBindingSize + kTagSize) {
    return false;
  }
  if (id.data[0] != kIdMarker || id.data[1] != kIdVersion) {
    return false;
  }

  const util::Bytes iv(id.data + 2, id.data + 2 + kIvSize);
  const util::ByteSpan aad(id.data, 2);
  const util::ByteSpan ciphertext(id.data + kIdHeaderSize,
                                  id.size - kIdHeaderSize);
  util::Bytes plaintext;
  util::SecureClearGuard clearPlaintext(plaintext);
  if (!crypto_.aesGcmDecrypt(spanOf(deviceSecret_), spanOf(iv), aad,
                             ciphertext, plaintext) ||
      plaintext.size() <= kBindingSize) {
    return false;
  }

  const size_t keySize = plaintext.size() - kBindingSize;
  if (keySize == 0) {
    return false;
  }
  const util::ByteSpan actualBinding(plaintext.data() + keySize, kBindingSize);
  if (!util::constantTimeEqual(actualBinding,
                               util::ByteSpan(rpIdHash.data, kBindingSize))) {
    return false;
  }
  privateKey.assign(plaintext.begin(), plaintext.begin() + keySize);
  return true;
}

bool CredentialStore::unwrapCredentialId(util::ByteSpan id,
                                         util::Bytes& privateKey) {
  return unwrapCredentialId(id,
                            util::ByteSpan(kLegacyBinding, kBindingSize),
                            privateKey);
}

bool CredentialStore::count(uint32_t& value) const {
  util::Bytes raw;
  if (!backend_.exists(kCountKey)) {
    value = 0;
    return true;
  }
  if (!backend_.read(kCountKey, raw) ||
      !bytesToU32(spanOf(raw), value)) {
    return false;
  }
  return value <= kMaxCredentials;
}

bool CredentialStore::writeCount(uint32_t value) {
  const util::Bytes raw = u32ToBytes(value);
  return backend_.write(kCountKey, spanOf(raw));
}

bool CredentialStore::writeRecord(uint32_t index,
                                  const CredentialRecord& record) {
  if (deviceSecret_.empty() || record.privateKey.empty()) {
    return false;
  }
  const util::Bytes iv = crypto_.random(kIvSize);
  if (iv.size() != kIvSize) {
    return false;
  }
  // Binding the key to the RP ID prevents swapping records between sites.
  const util::Bytes sealed = crypto_.aesGcmEncrypt(
      spanOf(deviceSecret_), spanOf(iv), spanOf(record.rpId),
      spanOf(record.privateKey));
  if (sealed.size() != record.privateKey.size() + kTagSize) {
    return false;
  }

  const util::Bytes blob =
      serializeRecord(record, spanOf(iv), spanOf(sealed));
  const std::string key = recordKey(index);
  return backend_.write(key.c_str(), spanOf(blob));
}

bool CredentialStore::readRecord(uint32_t index, CredentialRecord& record) {
  if (deviceSecret_.empty()) {
    return false;
  }
  const std::string key = recordKey(index);
  util::Bytes blob;
  if (!backend_.read(key.c_str(), blob)) {
    return false;
  }

  util::Bytes iv;
  util::Bytes sealed;
  if (!deserializeRecord(spanOf(blob), record, iv, sealed)) {
    return false;
  }
  util::Bytes privateKey;
  util::SecureClearGuard clearPrivateKey(privateKey);
  if (!crypto_.aesGcmDecrypt(spanOf(deviceSecret_), spanOf(iv),
                             spanOf(record.rpId), spanOf(sealed),
                             privateKey)) {
    return false;
  }
  record.privateKey = privateKey;
  return true;
}

bool CredentialStore::save(const CredentialRecord& record) {
  if (!ensureSecret() || record.credentialId.empty() ||
      record.privateKey.empty()) {
    return false;
  }
  uint32_t total = 0;
  if (!count(total) || total >= kMaxCredentials) {
    return false;
  }
  // A missing count key must not be trusted as zero: if any record slot
  // exists, writing slot 0 would destroy a credential whose count was lost.
  if (!backend_.exists(kCountKey)) {
    for (uint32_t i = 0; i < kMaxCredentials; ++i) {
      if (backend_.exists(recordKey(i).c_str())) {
        return false;
      }
    }
  }
  // A slot past the count was never exposed to a host; overwriting it clears
  // orphans left by an interrupted erase or count write.
  if (!writeRecord(total, record)) {
    return false;
  }
  return writeCount(total + 1);
}

CredentialStore::RecordLookup CredentialStore::lookupByCredentialId(
    util::ByteSpan id, CredentialRecord& record) {
  if (!ensureSecret() || id.data == nullptr || id.size == 0) {
    return RecordLookup::ReadFailed;
  }
  const util::Bytes target = util::toBytes(id);
  uint32_t total = 0;
  if (!count(total)) {
    return RecordLookup::ReadFailed;
  }
  bool readFailed = false;
  for (uint32_t i = 0; i < total; ++i) {
    const std::string key = recordKey(i);
    if (!backend_.exists(key.c_str())) {
      continue;
    }
    CredentialRecord candidate;
    util::SecureClearGuard clearCandidate(candidate.privateKey);
    if (!readRecord(i, candidate)) {
      readFailed = true;
      continue;
    }
    if (candidate.credentialId != target) {
      continue;
    }
    record = candidate;
    return RecordLookup::Found;
  }
  return readFailed ? RecordLookup::ReadFailed : RecordLookup::NotFound;
}

bool CredentialStore::loadByCredentialId(util::ByteSpan id,
                                         CredentialRecord& record) {
  return lookupByCredentialId(id, record) == RecordLookup::Found;
}

bool CredentialStore::findByRpId(const std::string& rpId,
                                 std::vector<CredentialRecord>& records) {
  records.clear();
  if (!ensureSecret()) {
    return false;
  }
  uint32_t total = 0;
  if (!count(total)) {
    return false;
  }
  for (uint32_t i = 0; i < total; ++i) {
    CredentialRecord candidate;
    util::SecureClearGuard clearCandidate(candidate.privateKey);
    if (readRecord(i, candidate) && candidate.rpId == rpId) {
      records.push_back(candidate);
    }
  }
  return true;
}

bool CredentialStore::loadRecords(std::vector<CredentialRecord>& records,
                                  bool& readFailed) {
  records.clear();
  readFailed = false;
  if (!ensureSecret()) return false;
  uint32_t total = 0;
  if (!count(total)) return false;
  for (uint32_t i = 0; i < total; ++i) {
    CredentialRecord record;
    if (!readRecord(i, record)) {
      readFailed = true;
      continue;
    }
    records.push_back(record);
    util::secureClear(record.privateKey);
  }
  return true;
}

bool CredentialStore::listCredentials(std::vector<CredentialSummary>& out) {
  out.clear();
  if (!ensureSecret()) {
    return false;
  }
  uint32_t total = 0;
  if (!count(total)) {
    return false;
  }
  for (uint32_t i = 0; i < total; ++i) {
    CredentialRecord candidate;
    if (!readRecord(i, candidate)) {
      util::secureClear(candidate.privateKey);
      continue;
    }
    out.push_back(CredentialSummary{i, candidate.rpId, candidate.userName,
                                    candidate.userDisplayName});
    util::secureClear(candidate.privateKey);
  }
  return true;
}

bool CredentialStore::eraseCredential(uint32_t slot) {
  if (!ensureSecret()) {
    return false;
  }
  uint32_t total = 0;
  if (!count(total) || slot >= total) {
    return false;
  }

  // Move the last record into the freed slot before erasing anything: a failed
  // write must leave every record intact and the old count untouched.
  const uint32_t last = total - 1;
  util::Bytes marker(10, 0);
  marker[0] = 2;
  for (size_t i = 0; i < 4; ++i) {
    marker[2 + i] = static_cast<uint8_t>((slot >> (24 - 8 * i)) & 0xFF);
    marker[6 + i] = static_cast<uint8_t>((last >> (24 - 8 * i)) & 0xFF);
  }
  if (!backend_.write(kDeleteRecoveryKey, spanOf(marker))) return false;
  if (slot != last) {
    CredentialRecord moved;
    if (!readRecord(last, moved) || !writeRecord(slot, moved)) {
      util::secureClear(moved.privateKey);
      return false;
    }
    util::secureClear(moved.privateKey);
  }
  marker[1] = 1;
  if (!backend_.write(kDeleteRecoveryKey, spanOf(marker))) return false;
  // shortcut: a count-write failure after the move leaves the old slot visible
  // as a duplicate; upgrade with a staging slot only if atomic count+move is required.
  if (!writeCount(last)) {
    return false;
  }
  marker[1] = 2;
  if (!backend_.write(kDeleteRecoveryKey, spanOf(marker))) return false;
  if (!backend_.erase(recordKey(last).c_str())) return false;
  return backend_.erase(kDeleteRecoveryKey);
}

bool CredentialStore::eraseCredentials() {
  const uint8_t marker = 1;
  if (!backend_.write(kDeleteRecoveryKey, spanOf(&marker, 1))) return false;
  bool ok = true;
  for (uint32_t i = 0; i < kMaxCredentials; ++i) {
    const std::string key = recordKey(i);
    // Erasing an absent key is reported as failure by both backends, so only
    // present slots count toward the result.
    if (backend_.exists(key.c_str())) {
      if (!backend_.erase(key.c_str())) {
        return false;
      }
    }
  }
  if (!writeCount(0)) {
    ok = false;
  }
  if (ok && !backend_.erase(kDeleteRecoveryKey)) ok = false;
  return ok;
}

bool CredentialStore::updateSignCount(util::ByteSpan id, uint32_t signCount) {
  if (!ensureSecret() || id.data == nullptr || id.size == 0) {
    return false;
  }
  const util::Bytes target = util::toBytes(id);
  uint32_t total = 0;
  if (!count(total)) {
    return false;
  }
  for (uint32_t i = 0; i < total; ++i) {
    CredentialRecord candidate;
    if (!readRecord(i, candidate)) {
      util::secureClear(candidate.privateKey);
      continue;
    }
    if (candidate.credentialId != target) {
      util::secureClear(candidate.privateKey);
      continue;
    }
    candidate.signCount = signCount;
    const bool written = writeRecord(i, candidate);
    util::secureClear(candidate.privateKey);
    return written;
  }
  return false;
}

std::string CredentialStore::legacyCounterKey(util::ByteSpan id) const {
  const util::Bytes digest = crypto_.sha256(id);
  static const char kHex[] = "0123456789abcdef";
  std::string key = "n";
  for (size_t i = 0; i < 6 && i < digest.size(); ++i) {
    key.push_back(kHex[digest[i] >> 4]);
    key.push_back(kHex[digest[i] & 0x0F]);
  }
  return key;
}

bool CredentialStore::loadLegacySignCount(util::ByteSpan id,
                                          uint32_t& signCount) {
  if (!ensureSecret() || id.data == nullptr || id.size == 0) {
    return false;
  }
  util::Bytes raw;
  const std::string key = legacyCounterKey(id);
  if (!backend_.exists(key.c_str())) {
    signCount = 0;
    return true;
  }
  if (!backend_.read(key.c_str(), raw)) {
    return false;
  }
  return bytesToU32(spanOf(raw), signCount);
}

bool CredentialStore::updateLegacySignCount(util::ByteSpan id,
                                            uint32_t signCount) {
  if (!ensureSecret() || id.data == nullptr || id.size == 0) {
    return false;
  }
  const util::Bytes raw = u32ToBytes(signCount);
  const std::string key = legacyCounterKey(id);
  return backend_.write(key.c_str(), spanOf(raw));
}

bool CredentialStore::persistPinState() {
  const util::Bytes state = {pinRetries_,
                             static_cast<uint8_t>(pinBlocked_ ? 1 : 0)};
  const bool primary = backend_.write(kPinStateKey, spanOf(state));
  const bool mirror = backend_.write(kPinStateMirrorKey, spanOf(state));
  return primary && mirror;
}

void CredentialStore::lockPinOnPersistenceFailure() {
  pinRetries_ = 0;
  pinBlocked_ = true;
  const util::Bytes locked = {0, 1};
  // Best effort: a reopened store takes the stricter of the two copies. If
  // both writes fail, this instance still refuses all PIN operations.
  backend_.write(kPinStateMirrorKey, spanOf(locked));
  backend_.write(kPinStateKey, spanOf(locked));
}

bool CredentialStore::setPin(util::ByteSpan pin) {
  if (!ensureSecret() || pin.data == nullptr || pin.size == 0) {
    return false;
  }
  util::Bytes hash = crypto_.sha256(pin);
  util::SecureClearGuard clearHash(hash);
  if (hash.size() != 32) {
    return false;
  }
  const util::Bytes iv = crypto_.random(kIvSize);
  if (iv.size() != kIvSize) {
    return false;
  }
  const util::ByteSpan aad(kPinAad, sizeof(kPinAad));
  const util::Bytes sealed =
      crypto_.aesGcmEncrypt(spanOf(deviceSecret_), spanOf(iv), aad,
                            spanOf(hash));
  if (sealed.size() != hash.size() + kTagSize) {
    return false;
  }

  util::Bytes blob;
  appendField(blob, iv.data(), iv.size());
  appendField(blob, sealed.data(), sealed.size());

  // State is written before the PIN hash: a failure between the two writes
  // must leave the device locked, not "PIN set with all retries restored".
  pinRetries_ = kInitialPinRetries;
  pinBlocked_ = false;
  if (!persistPinState() || !backend_.write(kPinKey, spanOf(blob))) {
    lockPinOnPersistenceFailure();
    return false;
  }
  return true;
}

void CredentialStore::registerPinFailure() {
  if (pinRetries_ > 0) {
    --pinRetries_;
  }
  if (pinRetries_ == 0) {
    pinBlocked_ = true;
  }
  if (!persistPinState()) {
    lockPinOnPersistenceFailure();
  }
}

bool CredentialStore::verifyPin(util::ByteSpan pin) {
  if (pin.data == nullptr || pin.size == 0) {
    return false;
  }
  util::Bytes suppliedHash = crypto_.sha256(pin);
  util::SecureClearGuard clearSupplied(suppliedHash);
  if (suppliedHash.size() != 32) {
    return false;
  }
  return verifyPinHash(spanOf(suppliedHash), false);
}

bool CredentialStore::verifyPinHashPrefix(util::ByteSpan left16) {
  if (left16.data == nullptr || left16.size != 16) {
    return false;
  }
  return verifyPinHash(left16, true);
}

bool CredentialStore::verifyPinHash(util::ByteSpan suppliedHash, bool prefix) {
  if (!ensureSecret() || pinBlocked_ || suppliedHash.data == nullptr) {
    return false;
  }
  util::Bytes blob;
  if (!backend_.read(kPinKey, blob)) {
    return false;
  }
  size_t offset = 0;
  util::Bytes iv;
  util::Bytes sealed;
  if (!readField(blob, offset, &iv, nullptr) ||
      !readField(blob, offset, &sealed, nullptr)) {
    return false;
  }

  const util::ByteSpan aad(kPinAad, sizeof(kPinAad));
  util::Bytes storedHash;
  util::SecureClearGuard clearStored(storedHash);
  if (!crypto_.aesGcmDecrypt(spanOf(deviceSecret_), spanOf(iv), aad,
                             spanOf(sealed), storedHash) ||
      storedHash.size() != 32) {
    registerPinFailure();
    return false;
  }
  const util::ByteSpan expected =
      prefix ? util::ByteSpan(storedHash.data(), 16) : spanOf(storedHash);
  if (!util::constantTimeEqual(expected, suppliedHash)) {
    registerPinFailure();
    return false;
  }
  pinRetries_ = kInitialPinRetries;
  if (!persistPinState()) {
    lockPinOnPersistenceFailure();
    return false;
  }
  return true;
}

bool CredentialStore::pinSet() const {
  // Existence is authoritative: a present but unreadable hash means PIN is
  // set, so UV stays enforced instead of silently falling back to button-only.
  return backend_.exists(kPinKey);
}

uint8_t CredentialStore::pinRetries() const { return pinRetries_; }

bool CredentialStore::pinBlocked() const { return pinBlocked_; }

bool CredentialStore::factoryReset() {
  if (!backend_.eraseAll()) {
    return false;
  }
  util::secureClear(deviceSecret_);
  initialized_ = false;
  pinRetries_ = kInitialPinRetries;
  pinBlocked_ = false;
  return true;
}

}  // namespace storage
