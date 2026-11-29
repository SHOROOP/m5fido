#include "NvsStorageBackend.h"

#include "NvsKeyAlias.h"

namespace storage {
namespace {

const char kNamespace[] = "fido2";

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
  if (nvsKey == nullptr || !nvsValueWritable(value)) {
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
