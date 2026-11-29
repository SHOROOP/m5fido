#pragma once

#include <map>
#include <string>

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

// Header-only backend used by native tests and by callers that do not need
// persistence across process restarts.
class MemoryStorageBackend : public StorageBackend {
 public:
  bool exists(const char* key) const override {
    return key != nullptr && entries_.find(key) != entries_.end();
  }

  bool read(const char* key, util::Bytes& value) const override {
    if (key == nullptr) {
      return false;
    }
    const std::map<std::string, util::Bytes>::const_iterator it =
        entries_.find(key);
    if (it == entries_.end()) {
      return false;
    }
    value = it->second;
    return true;
  }

  bool write(const char* key, util::ByteSpan value) override {
    if (key == nullptr) {
      return false;
    }
    entries_[key] = util::toBytes(value);
    return true;
  }

  bool erase(const char* key) override {
    if (key == nullptr) {
      return false;
    }
    return entries_.erase(key) != 0;
  }

  bool eraseAll() override {
    entries_.clear();
    return true;
  }

 private:
  std::map<std::string, util::Bytes> entries_;
};

}  // namespace storage
