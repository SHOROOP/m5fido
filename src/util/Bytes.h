#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace util {

// Owned byte buffer used across the portable (non-Arduino) modules.
using Bytes = std::vector<uint8_t>;

// Non-owning view into a caller-owned byte buffer.
struct ByteSpan {
  const uint8_t* data;
  size_t size;

  constexpr ByteSpan() : data(nullptr), size(0) {}
  constexpr ByteSpan(const uint8_t* bytes, size_t length)
      : data(bytes), size(length) {}
};

// Copies a span into an owned buffer.
inline Bytes toBytes(ByteSpan span) {
  if (span.data == nullptr || span.size == 0) {
    return Bytes{};
  }
  return Bytes(span.data, span.data + span.size);
}

// Compare fixed-size secrets without an early exit on mismatch.
inline bool constantTimeEqual(ByteSpan left, ByteSpan right) {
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

// Wipe secret bytes before releasing the backing allocation.
inline void secureClear(Bytes& bytes) noexcept {
  volatile uint8_t* raw = bytes.data();
  for (size_t i = 0; i < bytes.size(); ++i) {
    raw[i] = 0;
  }
  bytes.clear();
}

class SecureClearGuard {
 public:
  explicit SecureClearGuard(Bytes& bytes) : bytes_(bytes) {}
  ~SecureClearGuard() { secureClear(bytes_); }

  SecureClearGuard(const SecureClearGuard&) = delete;
  SecureClearGuard& operator=(const SecureClearGuard&) = delete;

 private:
  Bytes& bytes_;
};

}  // namespace util
