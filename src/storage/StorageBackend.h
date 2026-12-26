#pragma once

#include "../util/Bytes.h"

namespace storage {

// Minimal key/value abstraction over the device's persistent storage. The
// production implementation uses NVS; native tests use the in-memory version.
// `read` returns false when the key is absent or unreadable; `exists` tells
// those cases apart.
class StorageBackend {
 public:
  virtual ~StorageBackend() = default;

  virtual bool exists(const char* key) const = 0;
  virtual bool read(const char* key, util::Bytes& value) const = 0;
  virtual bool write(const char* key, util::ByteSpan value) = 0;
  virtual bool erase(const char* key) = 0;
  virtual bool eraseAll() = 0;
};

}  // namespace storage
