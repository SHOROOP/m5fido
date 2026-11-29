#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../util/Bytes.h"

namespace storage {

// NVS_KEY_NAME_MAX_SIZE is 16 including the terminating NUL.
constexpr size_t kMaxNvsKeyLength = 15;

// The portable store uses "pin_state_mirror" (16 characters), which NVS would
// reject. Fold any over-long key into a deterministic 13-character alias. The
// "L" prefix cannot collide with the short keys used by CredentialStore, and
// the 48-bit FNV-1a digest makes collisions between long keys negligible.
inline const char* nvsKeyFor(const char* key, char* alias, size_t aliasSize) {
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

// Preferences::putBytes() cannot persist an empty blob; report failure rather
// than claiming that the value was stored.
inline bool nvsValueWritable(util::ByteSpan value) {
  return value.data != nullptr && value.size != 0;
}

}  // namespace storage
