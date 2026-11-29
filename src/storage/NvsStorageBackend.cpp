#include "NvsStorageBackend.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace storage {
namespace {

const char kNamespace[] = "fido2";
// NVS_KEY_NAME_MAX_SIZE is 16 including the terminating NUL.
const size_t kMaxNvsKeyLength = 15;

// The portable store uses "pin_state_mirror" (16 characters), which NVS would
// reject. Fold any over-long key into a deterministic 13-character alias. The
// "L" prefix cannot collide with the short keys used by CredentialStore, and
// the 48-bit FNV-1a digest makes collisions between long keys negligible.
const char* nvsKeyFor(const char* key, char* alias, size_t aliasSize) {
  if (key == nullptr || key[0] == '\0') {
    return nullptr;
  }
  if (std::strlen(key) <= kMaxNvsKeyLength) {
    return key;
  }
  uint64_t hash = 1469598103934665603ULL;  // FNV-1a 64-bit offset basis.
  for (const unsigned char* p = reinterpret_cast<const unsigned char*>(key);
       *p != '\0'; ++p) {
    hash ^= *p;
    hash *= 1099511628211ULL;  // FNV-1a 64-bit prime.
  }
  std::snprintf(alias, aliasSize, "L%012llx",
                static_cast<unsigned long long>(hash & 0xFFFFFFFFFFFFULL));
  return alias;
}

}  // namespace

bool NvsStorageBackend::begin() {
  return prefs_.begin(kNamespace, false);
}

bool NvsStorageBackend::exists(const char* key) const {
  char alias[16];
  const char* nvsKey = nvsKeyFor(key, alias, sizeof(alias));
  return nvsKey != nullptr && prefs_.isKey(nvsKey);
}

bool NvsStorageBackend::read(const char* key, util::Bytes& value) const {
  char alias[16];
  const char* nvsKey = nvsKeyFor(key, alias, sizeof(alias));
  if (nvsKey == nullptr) {
    return false;
  }
  // Never use a zero length as the "absent" signal: NVS can hold an empty
  // blob and that still means the key exists.
  if (!prefs_.isKey(nvsKey)) {
    return false;
  }
  const size_t length = prefs_.getBytesLength(nvsKey);
  value.assign(length, 0);
  if (length == 0) {
    return true;
  }
  const size_t received = prefs_.getBytes(nvsKey, value.data(), length);
  if (received != length) {
    value.clear();
    return false;
  }
  return true;
}

bool NvsStorageBackend::write(const char* key, util::ByteSpan value) {
  char alias[16];
  const char* nvsKey = nvsKeyFor(key, alias, sizeof(alias));
  if (nvsKey == nullptr || value.data == nullptr || value.size == 0) {
    // Preferences::putBytes() cannot persist an empty blob; report failure
    // rather than claiming that the value was stored.
    return false;
  }
  return prefs_.putBytes(nvsKey, value.data, value.size) == value.size;
}

bool NvsStorageBackend::erase(const char* key) {
  char alias[16];
  const char* nvsKey = nvsKeyFor(key, alias, sizeof(alias));
  if (nvsKey == nullptr) {
    return false;
  }
  return prefs_.remove(nvsKey);
}

bool NvsStorageBackend::eraseAll() {
  // Preferences::clear() calls nvs_erase_all() on the open handle only, so
  // other namespaces (in particular BLE bonding data) are left untouched.
  return prefs_.clear();
}

}  // namespace storage
