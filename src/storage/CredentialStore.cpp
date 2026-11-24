#include "CredentialStore.h"

namespace storage {
namespace {

const char kSecretKey[] = "dev_secret";
const char kCountKey[] = "cred_count";
const char kPinKey[] = "pin_hash";
const char kPinStateKey[] = "pin_state";
const char kRecordPrefix[] = "cred_";

// Device secret and AES-GCM parameters for self-contained credential IDs.
const uint8_t kIdMarker = 0x01;
const uint8_t kIdVersion = 0x01;
const size_t kIvSize = 12;
const size_t kTagSize = 16;
// sha256(privateKey)[0..7] stands in for rpIdHash[0..7]: makeCredentialId()
// receives only the private key, so the binding bytes are derived from it.
const size_t kBindingSize = 8;
const size_t kIdHeaderSize = 2 + kIvSize;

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

// Avoid early-exit timing leaks when comparing hashes and binding bytes.
bool constantTimeEqual(util::ByteSpan left, util::ByteSpan right) {
  if (left.size != right.size || left.data == nullptr ||
      right.data == nullptr) {
    return false;
  }
  uint8_t difference = 0;
  for (size_t i = 0; i < left.size; ++i) {
    difference |= left.data[i] ^ right.data[i];
  }
  return difference == 0;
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
    if (stored.empty()) {
      return false;
    }
    deviceSecret_ = stored;
  } else {
    deviceSecret_ = crypto_.random(32);
    if (deviceSecret_.empty() ||
        !backend_.write(kSecretKey, spanOf(deviceSecret_))) {
      deviceSecret_.clear();
      return false;
    }
  }
  initialized_ = true;

  util::Bytes state;
  if (backend_.read(kPinStateKey, state) && state.size() >= 2) {
    pinRetries_ = state[0] > kInitialPinRetries ? kInitialPinRetries : state[0];
    pinBlocked_ = state[1] != 0;
  } else {
    pinRetries_ = kInitialPinRetries;
    pinBlocked_ = false;
  }
  return true;
}

bool CredentialStore::ensureSecret() {
  return initialized_ ? true : init();
}

util::Bytes CredentialStore::makeCredentialId(util::ByteSpan privateKey) {
  util::Bytes result;
  if (!ensureSecret() || privateKey.data == nullptr || privateKey.size == 0) {
    return result;
  }

  const util::Bytes digest = crypto_.sha256(privateKey);
  if (digest.size() < kBindingSize) {
    return result;
  }
  const util::Bytes binding(digest.begin(), digest.begin() + kBindingSize);
  const util::Bytes iv = crypto_.random(kIvSize);
  if (iv.size() != kIvSize) {
    return result;
  }

  util::Bytes plaintext = util::toBytes(privateKey);
  plaintext.insert(plaintext.end(), binding.begin(), binding.end());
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

bool CredentialStore::unwrapCredentialId(util::ByteSpan id,
                                         util::Bytes& privateKey) {
  privateKey.clear();
  if (!ensureSecret() || id.data == nullptr ||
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
  if (!crypto_.aesGcmDecrypt(spanOf(deviceSecret_), spanOf(iv), aad,
                             ciphertext, plaintext) ||
      plaintext.size() <= kBindingSize) {
    return false;
  }

  const size_t keySize = plaintext.size() - kBindingSize;
  util::Bytes candidate(plaintext.begin(), plaintext.begin() + keySize);
  const util::Bytes expected = crypto_.sha256(spanOf(candidate));
  if (expected.size() < kBindingSize) {
    return false;
  }
  const util::ByteSpan expectedBinding(expected.data(), kBindingSize);
  const util::ByteSpan actualBinding(plaintext.data() + keySize, kBindingSize);
  if (!constantTimeEqual(expectedBinding, actualBinding)) {
    return false;
  }
  privateKey = candidate;
  return true;
}

bool CredentialStore::count(uint32_t& value) const {
  util::Bytes raw;
  if (!backend_.read(kCountKey, raw)) {
    value = 0;
    return true;
  }
  return bytesToU32(spanOf(raw), value);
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
  if (!writeRecord(total, record)) {
    return false;
  }
  return writeCount(total + 1);
}

bool CredentialStore::loadByCredentialId(util::ByteSpan id,
                                         CredentialRecord& record) {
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
    if (!readRecord(i, candidate) || candidate.credentialId != target) {
      continue;
    }
    record = candidate;
    return true;
  }
  return false;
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
    if (readRecord(i, candidate) && candidate.rpId == rpId) {
      records.push_back(candidate);
    }
  }
  return true;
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
    if (!readRecord(i, candidate) || candidate.credentialId != target) {
      continue;
    }
    candidate.signCount = signCount;
    return writeRecord(i, candidate);
  }
  return false;
}

bool CredentialStore::persistPinState() {
  const util::Bytes state = {pinRetries_,
                             static_cast<uint8_t>(pinBlocked_ ? 1 : 0)};
  return backend_.write(kPinStateKey, spanOf(state));
}

bool CredentialStore::setPin(util::ByteSpan pin) {
  if (!ensureSecret() || pin.data == nullptr || pin.size == 0) {
    return false;
  }
  const util::Bytes hash = crypto_.sha256(pin);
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
  if (!backend_.write(kPinKey, spanOf(blob))) {
    return false;
  }
  pinRetries_ = kInitialPinRetries;
  pinBlocked_ = false;
  return persistPinState();
}

void CredentialStore::registerPinFailure() {
  if (pinRetries_ > 0) {
    --pinRetries_;
  }
  if (pinRetries_ == 0) {
    pinBlocked_ = true;
  }
  persistPinState();
}

bool CredentialStore::verifyPin(util::ByteSpan pin) {
  if (!ensureSecret() || pin.data == nullptr || pin.size == 0 || pinBlocked_) {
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
  if (!crypto_.aesGcmDecrypt(spanOf(deviceSecret_), spanOf(iv), aad,
                             spanOf(sealed), storedHash)) {
    registerPinFailure();
    return false;
  }
  const util::Bytes suppliedHash = crypto_.sha256(pin);
  if (!constantTimeEqual(spanOf(storedHash), spanOf(suppliedHash))) {
    registerPinFailure();
    return false;
  }
  pinRetries_ = kInitialPinRetries;
  return persistPinState();
}

uint8_t CredentialStore::pinRetries() const { return pinRetries_; }

bool CredentialStore::pinBlocked() const { return pinBlocked_; }

bool CredentialStore::factoryReset() {
  if (!backend_.eraseAll()) {
    return false;
  }
  deviceSecret_.clear();
  initialized_ = false;
  pinRetries_ = kInitialPinRetries;
  pinBlocked_ = false;
  return true;
}

}  // namespace storage
