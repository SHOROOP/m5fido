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
// alias (see the .cpp) so the portable store need not know that limit. The
// FNV-1a-48 alias format ("L" + 12 hex digits) is a stable on-disk format
// constant: changing it later would make aliased keys unreadable.
class NvsStorageBackend final : public StorageBackend {
 public:
  // Opens the "fido2" namespace read/write. Returns false on failure; the
  // caller must not build a CredentialStore on a backend that failed to open.
  bool begin();

  // StorageBackend: read() returns false when the key is absent (an existing
  // zero-length blob is returned as an empty value, i.e. still present), but
  // also for a present-but-corrupt/short blob whose bytes could not be read
  // back in full: the interface has no separate error channel. write(), erase()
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
