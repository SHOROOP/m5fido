#include "Cbor.h"

#include <cstring>

namespace cbor {
namespace {

constexpr uint8_t kMajorUint = 0;
constexpr uint8_t kMajorNint = 1;
constexpr uint8_t kMajorBytes = 2;
constexpr uint8_t kMajorText = 3;
constexpr uint8_t kMajorArray = 4;
constexpr uint8_t kMajorMap = 5;
constexpr uint8_t kMajorTag = 6;
constexpr uint8_t kMajorSimple = 7;

constexpr uint64_t kSimpleFalse = 20;
constexpr uint64_t kSimpleTrue = 21;
constexpr uint64_t kSimpleNull = 22;

// CTAP2 messages are shallow; the limit only guards against hostile input.
constexpr size_t kMaxSkipDepth = 64;

size_t headSize(uint64_t value) {
  if (value < 24) return 1;
  if (value <= 0xFF) return 2;
  if (value <= 0xFFFF) return 3;
  if (value <= 0xFFFFFFFFULL) return 5;
  return 9;
}

}  // namespace

Reader::Reader(util::ByteSpan input) : data_(input.data), size_(input.size) {
  if (data_ == nullptr) {
    size_ = 0;
  }
}

bool Reader::parseHead(size_t at, Head& head) const {
  if (data_ == nullptr || at >= size_) {
    return false;
  }

  const uint8_t initial = data_[at];
  const uint8_t major = initial >> 5;
  const uint8_t info = initial & 0x1F;

  uint64_t arg = 0;
  size_t payload = 0;
  if (info < 24) {
    arg = info;
    payload = at + 1;
  } else if (info <= 27) {
    const size_t extra = static_cast<size_t>(1) << (info - 24);
    if (size_ - at - 1 < extra) {
      return false;
    }
    for (size_t i = 0; i < extra; ++i) {
      arg = (arg << 8) | data_[at + 1 + i];
    }
    payload = at + 1 + extra;
  } else {
    return false;  // 28..30 reserved, 31 indefinite: unsupported.
  }

  if (major == kMajorTag) {
    return false;  // Tags are not used by this codec.
  }
  if (major == kMajorSimple) {
    if (info >= 24) {
      return false;  // Floats and extended simple values are unsupported.
    }
    if (arg != kSimpleFalse && arg != kSimpleTrue && arg != kSimpleNull) {
      return false;
    }
  }
  if (major == kMajorBytes || major == kMajorText) {
    if (arg > size_ - payload) {
      return false;  // Truncated string payload.
    }
  }
  if (major == kMajorArray || major == kMajorMap) {
    if (arg > static_cast<uint64_t>(SIZE_MAX)) {
      return false;
    }
  }

  head.major = major;
  head.arg = arg;
  head.payload = payload;
  return true;
}

bool Reader::peek(Head& head) {
  if (!hasHead_) {
    Head parsed;
    if (!parseHead(pos_, parsed)) {
      return false;
    }
    head_ = parsed;
    hasHead_ = true;
  }
  head = head_;
  return true;
}

bool Reader::next(Type& type) {
  Head head;
  if (!peek(head)) {
    return false;
  }

  switch (head.major) {
    case kMajorUint:
      type = Type::Uint;
      break;
    case kMajorNint:
      type = Type::Nint;
      break;
    case kMajorBytes:
      type = Type::Bytes;
      break;
    case kMajorText:
      type = Type::Text;
      break;
    case kMajorArray:
      type = Type::Array;
      break;
    case kMajorMap:
      type = Type::Map;
      break;
    case kMajorSimple:
      type = (head.arg == kSimpleNull) ? Type::Null : Type::Bool;
      break;
    default:
      return false;
  }
  return true;
}

bool Reader::readUint(uint64_t& value) {
  Head head;
  if (!peek(head) || head.major != kMajorUint) {
    return false;
  }
  value = head.arg;
  pos_ = head.payload;
  hasHead_ = false;
  return true;
}

bool Reader::readInt(int64_t& value) {
  Head head;
  if (!peek(head)) {
    return false;
  }

  if (head.major == kMajorUint) {
    if (head.arg > static_cast<uint64_t>(INT64_MAX)) {
      return false;
    }
    value = static_cast<int64_t>(head.arg);
  } else if (head.major == kMajorNint) {
    if (head.arg > static_cast<uint64_t>(INT64_MAX)) {
      return false;
    }
    value = -1 - static_cast<int64_t>(head.arg);
  } else {
    return false;
  }

  pos_ = head.payload;
  hasHead_ = false;
  return true;
}

bool Reader::readBytes(util::ByteSpan& value) {
  Head head;
  if (!peek(head) || head.major != kMajorBytes) {
    return false;
  }
  value.data = data_ + head.payload;
  value.size = static_cast<size_t>(head.arg);
  pos_ = head.payload + value.size;
  hasHead_ = false;
  return true;
}

bool Reader::readText(util::ByteSpan& value) {
  Head head;
  if (!peek(head) || head.major != kMajorText) {
    return false;
  }
  value.data = data_ + head.payload;
  value.size = static_cast<size_t>(head.arg);
  pos_ = head.payload + value.size;
  hasHead_ = false;
  return true;
}

bool Reader::readBool(bool& value) {
  Head head;
  if (!peek(head) || head.major != kMajorSimple) {
    return false;
  }
  if (head.arg == kSimpleTrue) {
    value = true;
  } else if (head.arg == kSimpleFalse) {
    value = false;
  } else {
    return false;
  }
  pos_ = head.payload;
  hasHead_ = false;
  return true;
}

bool Reader::enterArray(size_t& count) {
  Head head;
  if (!peek(head) || head.major != kMajorArray) {
    return false;
  }
  count = static_cast<size_t>(head.arg);
  pos_ = head.payload;
  hasHead_ = false;
  return true;
}

bool Reader::enterMap(size_t& count) {
  Head head;
  if (!peek(head) || head.major != kMajorMap) {
    return false;
  }

  // CTAP maps are shallow and tiny. Comparing the raw key bytes (not just
  // their decoded value) keeps distinct CBOR encodings from colliding.
  constexpr size_t kMaxCheckedKeys = 16;
  struct KeySpan {
    const uint8_t* data;
    size_t size;
  };
  KeySpan keys[kMaxCheckedKeys];
  size_t seen = 0;

  const size_t content = head.payload;
  pos_ = content;
  hasHead_ = false;
  if (head.arg > kMaxCheckedKeys) {
    pos_ = size_;
    return false;
  }
  for (uint64_t i = 0; i < head.arg; ++i) {
    const size_t keyStart = pos_;
    if (!skipItem(0)) {
      pos_ = size_;
      hasHead_ = false;
      return false;
    }
    const size_t keySize = pos_ - keyStart;
    for (size_t j = 0; j < seen; ++j) {
      if (keys[j].size == keySize &&
          std::memcmp(keys[j].data, data_ + keyStart, keySize) == 0) {
        pos_ = size_;
        hasHead_ = false;
        return false;
      }
    }
    keys[seen++] = KeySpan{data_ + keyStart, keySize};
    if (!skipItem(0)) {
      pos_ = size_;
      hasHead_ = false;
      return false;
    }
  }

  count = static_cast<size_t>(head.arg);
  pos_ = content;
  hasHead_ = false;
  return true;
}

bool Reader::skip() { return skipItem(0); }

bool Reader::skipItem(size_t depth) {
  if (depth > kMaxSkipDepth) {
    return false;
  }

  Head head;
  if (!peek(head)) {
    return false;
  }

  if (head.major == kMajorArray || head.major == kMajorMap) {
    if (head.major == kMajorMap && head.arg > 0x7FFFFFFFFFFFFFFFULL) {
      return false;  // Pair count would overflow when doubled.
    }
    pos_ = head.payload;
    hasHead_ = false;
    const uint64_t children =
        (head.major == kMajorMap) ? head.arg * 2 : head.arg;
    for (uint64_t i = 0; i < children; ++i) {
      if (!skipItem(depth + 1)) {
        return false;
      }
    }
    return true;
  }

  size_t end = head.payload;
  if (head.major == kMajorBytes || head.major == kMajorText) {
    end += static_cast<size_t>(head.arg);
  }
  pos_ = end;
  hasHead_ = false;
  return true;
}

bool Reader::done() const { return pos_ >= size_; }

Writer::Writer(uint8_t* out, size_t cap) : out_(out), cap_(out ? cap : 0) {}

bool Writer::writeHead(uint8_t major, uint64_t value) {
  if (failed_) {
    return false;
  }

  const size_t need = headSize(value);
  if (remaining() < need) {
    failed_ = true;
    return false;
  }

  uint8_t* p = out_ + pos_;
  const uint8_t base = static_cast<uint8_t>(major << 5);
  if (value < 24) {
    p[0] = static_cast<uint8_t>(base | value);
  } else if (value <= 0xFF) {
    p[0] = static_cast<uint8_t>(base | 24);
    p[1] = static_cast<uint8_t>(value);
  } else if (value <= 0xFFFF) {
    p[0] = static_cast<uint8_t>(base | 25);
    p[1] = static_cast<uint8_t>(value >> 8);
    p[2] = static_cast<uint8_t>(value);
  } else if (value <= 0xFFFFFFFFULL) {
    p[0] = static_cast<uint8_t>(base | 26);
    for (int i = 0; i < 4; ++i) {
      p[1 + i] = static_cast<uint8_t>(value >> (8 * (3 - i)));
    }
  } else {
    p[0] = static_cast<uint8_t>(base | 27);
    for (int i = 0; i < 8; ++i) {
      p[1 + i] = static_cast<uint8_t>(value >> (8 * (7 - i)));
    }
  }
  pos_ += need;
  return true;
}

bool Writer::writeHeadAndPayload(uint8_t major, util::ByteSpan value) {
  if (failed_) {
    return false;
  }
  if (value.size != 0 && value.data == nullptr) {
    failed_ = true;
    return false;
  }

  const size_t head = headSize(value.size);
  if (value.size > remaining() || head > remaining() - value.size) {
    failed_ = true;
    return false;
  }

  if (!writeHead(major, value.size)) {
    return false;
  }
  if (value.size != 0) {
    std::memcpy(out_ + pos_, value.data, value.size);
  }
  pos_ += value.size;
  return true;
}

bool Writer::writeUint(uint64_t value) { return writeHead(kMajorUint, value); }

bool Writer::writeInt(int64_t value) {
  if (value >= 0) {
    return writeHead(kMajorUint, static_cast<uint64_t>(value));
  }
  // CBOR encodes -1 - n; bitwise NOT maps two's complement to n exactly,
  // including INT64_MIN.
  return writeHead(kMajorNint, ~static_cast<uint64_t>(value));
}

bool Writer::writeBytes(util::ByteSpan value) {
  return writeHeadAndPayload(kMajorBytes, value);
}

bool Writer::writeText(util::ByteSpan value) {
  return writeHeadAndPayload(kMajorText, value);
}

bool Writer::writeBool(bool value) {
  return writeHead(kMajorSimple, value ? kSimpleTrue : kSimpleFalse);
}

bool Writer::writeNull() { return writeHead(kMajorSimple, kSimpleNull); }

bool Writer::beginArray(size_t count) {
  return writeHead(kMajorArray, static_cast<uint64_t>(count));
}

bool Writer::beginMap(size_t count) {
  return writeHead(kMajorMap, static_cast<uint64_t>(count));
}

util::ByteSpan Writer::result() const { return util::ByteSpan{out_, pos_}; }

}  // namespace cbor
