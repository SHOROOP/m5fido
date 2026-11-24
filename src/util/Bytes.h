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

}  // namespace util
