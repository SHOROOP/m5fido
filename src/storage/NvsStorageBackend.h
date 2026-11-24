#pragma once

#include <Preferences.h>

#include "StorageBackend.h"

namespace storage {

// Persistent StorageBackend for the ESP32 Arduino core. All values live as
// blobs in the single NVS namespace "fido2", so eraseAll() clears exactly that
// namespace and never touches the rest of the device's NVS (BLE bonds, etc.).
//
// Arduino/ESP-IDF types are deliberately confined to this file and its .cpp;
// the portable CredentialStore only sees the StorageBackend interface.
//
// Call begin() from setup() after nvs_flash_init() has succeeded. Keys longer
// than the NVS limit of 15 characters are mapped to a deterministic short
// alias (see the .cpp) so the portable store need not know that limit.
class NvsStorageBackend final : public StorageBackend {
 public:
  // Opens the "fido2" namespace read/write. Returns false on failure; the
  // caller must not build a CredentialStore on a backend that failed to open.
  bool begin();

  // StorageBackend: read() returns false only when the key is absent (an
  // existing zero-length blob is returned as an empty value). write(), erase()
  // and eraseAll() report the real outcome of the underlying NVS operation.
  bool read(const char* key, util::Bytes& value) const override;
  bool write(const char* key, util::ByteSpan value) override;
  bool erase(const char* key) override;
  bool eraseAll() override;

 private:
  // NVS is single-threaded here; the mutable member exists only because
  // StorageBackend::read() is const while Preferences::isKey() is not.
  mutable Preferences prefs_;
};

}  // namespace storage
