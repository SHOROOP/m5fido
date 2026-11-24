#pragma once

#include <cstddef>
#include <cstdint>

#include "../util/Bytes.h"

namespace cbor {

enum class Type { Uint, Nint, Bytes, Text, Array, Map, Bool, Null };

// Streaming CBOR reader over a caller-owned buffer. Supports the subset used by
// CTAP2: unsigned/negative integers, byte/text strings, arrays, maps, booleans
// and null. Indefinite-length items, tags, floats and other simple values are
// rejected. Performs no allocations.
//
// Call next() to learn the type of the upcoming item, then consume it with the
// matching read*()/enterArray()/enterMap()/skip(). next() does not consume, so
// every reported item must be consumed exactly once before the next next().
class Reader {
 public:
  explicit Reader(util::ByteSpan input);

  bool next(Type& type);
  bool readUint(uint64_t& value);
  bool readInt(int64_t& value);
  bool readBytes(util::ByteSpan& value);
  bool readText(util::ByteSpan& value);
  bool readBool(bool& value);
  bool enterArray(size_t& count);
  bool enterMap(size_t& count);
  bool skip();
  bool done() const;

 private:
  struct Head {
    uint8_t major = 0;
    uint64_t arg = 0;
    size_t payload = 0;
  };

  bool parseHead(size_t at, Head& head) const;
  bool peek(Head& head);
  bool skipItem(size_t depth);

  const uint8_t* data_ = nullptr;
  size_t size_ = 0;
  size_t pos_ = 0;
  bool hasHead_ = false;
  Head head_;
};

// CBOR writer into a fixed caller-owned buffer. Never allocates and emits
// minimal-length (canonical) heads only; indefinite-length output is not
// produced. Every method returns false on failure. After the first failure the
// writer latches into a failed state and refuses further writes; result() then
// contains only the bytes written before the failure.
class Writer {
 public:
  Writer(uint8_t* out, size_t cap);

  bool writeUint(uint64_t value);
  bool writeInt(int64_t value);
  bool writeBytes(util::ByteSpan value);
  bool writeText(util::ByteSpan value);
  bool writeBool(bool value);
  bool writeNull();
  bool beginArray(size_t count);
  bool beginMap(size_t count);
  util::ByteSpan result() const;

 private:
  bool writeHead(uint8_t major, uint64_t value);
  bool writeHeadAndPayload(uint8_t major, util::ByteSpan value);
  size_t remaining() const { return cap_ - pos_; }

  uint8_t* out_ = nullptr;
  size_t cap_ = 0;
  size_t pos_ = 0;
  bool failed_ = false;
};

}  // namespace cbor
