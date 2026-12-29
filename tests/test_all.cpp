#include <unity.h>

#include <cctype>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
#include <queue>
#include <string>
#include <type_traits>
#include <thread>
#include <utility>
#include <vector>

#include "../src/ble/FidoBle.h"
#include "../src/ble/FidoFraming.cpp"
#include "../src/cbor/Cbor.cpp"
#include "../src/crypto/Crypto.h"
#include "../src/crypto/MbedTlsCrypto.cpp"
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include "../src/storage/CredentialStore.cpp"
#include "../src/storage/NvsKeyAlias.h"
#include "../tests/support/Fakes.h"
#include "../src/ctap/ClientPin.cpp"
#include "../src/ctap/Ctap.cpp"
#include "../src/ctap/GetAssertion.cpp"
#include "../src/ctap/GetInfo.cpp"
#include "../src/ctap/MakeCredential.cpp"
#include "../src/fido2/Authenticator.cpp"
#include "../src/fido2/Authenticator.h"
#include "../src/settings/CredentialAccountManager.cpp"
#include "../src/settings/CredentialAccountManager.h"
#include "../src/settings/Settings.cpp"
#include "../src/settings/Settings.h"
#include "../src/ui/M5Ui.h"
#include "../src/ui/PromptCueGate.h"
#include "../src/ui/StatusFormat.h"
#include "../src/ui/BootLogo.h"
#include "../src/util/CancelFlag.h"

size_t g_espRandomCalls = 0;

namespace {

// Test-only allocation tracker used to prove secrets are zeroed before their
// heap buffers are released.
bool g_wipeProbeArmed = false;
uint8_t g_wipeProbeSecret[32] = {0};
size_t g_wipeProbeSecretSize = 0;
size_t g_wipeProbeLeaks = 0;

struct alignas(std::max_align_t) TrackedAllocationHeader {
  size_t size;
};

void* allocateTracked(std::size_t size) {
  void* raw = std::malloc(sizeof(TrackedAllocationHeader) + size);
  if (raw == nullptr) {
    return nullptr;
  }
  static_cast<TrackedAllocationHeader*>(raw)->size = size;
  return static_cast<TrackedAllocationHeader*>(raw) + 1;
}

void releaseTracked(void* ptr) noexcept {
  if (ptr == nullptr) {
    return;
  }
  auto* header = static_cast<TrackedAllocationHeader*>(ptr) - 1;
  if (g_wipeProbeArmed && g_wipeProbeSecretSize > 0 &&
      header->size >= g_wipeProbeSecretSize) {
    const auto* bytes = static_cast<const uint8_t*>(ptr);
    for (size_t i = 0; i + g_wipeProbeSecretSize <= header->size; ++i) {
      if (std::memcmp(bytes + i, g_wipeProbeSecret,
                      g_wipeProbeSecretSize) == 0) {
        ++g_wipeProbeLeaks;
        break;
      }
    }
  }
  std::free(header);
}

}  // namespace

void* operator new(std::size_t size) {
  void* ptr = allocateTracked(size);
  if (ptr == nullptr) {
    throw std::bad_alloc();
  }
  return ptr;
}

void* operator new[](std::size_t size) { return ::operator new(size); }

void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  return allocateTracked(size);
}

void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
  return allocateTracked(size);
}

void operator delete(void* ptr) noexcept { releaseTracked(ptr); }
void operator delete[](void* ptr) noexcept { releaseTracked(ptr); }
void operator delete(void* ptr, std::size_t) noexcept { releaseTracked(ptr); }
void operator delete[](void* ptr, std::size_t) noexcept {
  releaseTracked(ptr);
}
void operator delete(void* ptr, const std::nothrow_t&) noexcept {
  releaseTracked(ptr);
}
void operator delete[](void* ptr, const std::nothrow_t&) noexcept {
  releaseTracked(ptr);
}

// Stand-in for the ESP32 hardware RNG used by MbedTlsCrypto in native tests.
extern "C" void esp_fill_random(void* buf, size_t len) {
  ++g_espRandomCalls;
  auto* out = static_cast<unsigned char*>(buf);
  for (size_t i = 0; i < len; ++i) {
    out[i] = static_cast<unsigned char>((i * 37 + 11) & 0xFF);
  }
}

namespace {

// The UI calls connected() through a const FidoBle reference. Pin that
// contract here; runtime BLE state is checked on hardware.
template <typename T, typename = void>
struct HasConstBoolConnected : std::false_type {};

template <typename T>
struct HasConstBoolConnected<T, decltype(void(std::declval<const T&>().connected()))>
    : std::is_same<decltype(std::declval<const T&>().connected()), bool> {};

// M5Ui consumes this from its blocking prompt loop: the BLE callback must be
// able to signal cancellation without waiting for the main loop to drain
// queued CTAP requests.
template <typename T, typename = void>
struct HasConsumeCancelRequest : std::false_type {};

template <typename T>
struct HasConsumeCancelRequest<T, decltype(void(std::declval<T&>().consumeCancelRequest()))>
    : std::is_same<decltype(std::declval<T&>().consumeCancelRequest()), bool> {};

template <typename T, typename = void>
struct HasInitRadio : std::false_type {};

template <typename T>
struct HasInitRadio<T, decltype(void(std::declval<T&>().initRadio()))>
    : std::true_type {};

util::ByteSpan spanOf(const util::Bytes& bytes) {
  return util::ByteSpan{bytes.data(), bytes.size()};
}

util::ByteSpan spanOf(const uint8_t* data, size_t size) {
  return util::ByteSpan{data, size};
}

util::Bytes wipeTestKey(uint8_t seed) {
  util::Bytes key(32, 0);
  uint32_t value = 0x9E3779B9u ^ (static_cast<uint32_t>(seed) * 0x85EBCA6Bu);
  for (size_t i = 0; i < key.size(); ++i) {
    value ^= value << 13;
    value ^= value >> 17;
    value ^= value << 5;
    key[i] = static_cast<uint8_t>(value & 0xFF);
  }
  return key;
}

void beginWipeProbe(util::ByteSpan secret) {
  TEST_ASSERT_TRUE(secret.data != nullptr);
  TEST_ASSERT_TRUE(secret.size > 0);
  TEST_ASSERT_TRUE(secret.size <= sizeof(g_wipeProbeSecret));
  std::memcpy(g_wipeProbeSecret, secret.data, secret.size);
  g_wipeProbeSecretSize = secret.size;
  g_wipeProbeLeaks = 0;
  g_wipeProbeArmed = true;
}

size_t endWipeProbe() {
  g_wipeProbeArmed = false;
  g_wipeProbeSecretSize = 0;
  return g_wipeProbeLeaks;
}

uint8_t mbedHexNibble(char c) {
  return static_cast<uint8_t>(c >= '0' && c <= '9' ? c - '0'
                              : c >= 'a' && c <= 'f' ? c - 'a' + 10
                                                     : c - 'A' + 10);
}

util::Bytes mbedHex(const char* hex) {
  util::Bytes bytes;
  for (size_t i = 0; hex[i] != '\0' && hex[i + 1] != '\0'; i += 2) {
    bytes.push_back(static_cast<uint8_t>((mbedHexNibble(hex[i]) << 4) |
                                         mbedHexNibble(hex[i + 1])));
  }
  return bytes;
}

util::Bytes mbedDerInteger(const util::Bytes& value) {
  util::Bytes der{0x02};
  const bool pad = (value.front() & 0x80) != 0;
  der.push_back(static_cast<uint8_t>(value.size() + (pad ? 1 : 0)));
  if (pad) {
    der.push_back(0x00);
  }
  der.insert(der.end(), value.begin(), value.end());
  return der;
}

util::Bytes mbedDerSignature(const util::Bytes& r, const util::Bytes& s) {
  const util::Bytes rDer = mbedDerInteger(r);
  const util::Bytes sDer = mbedDerInteger(s);
  util::Bytes der{0x30, static_cast<uint8_t>(rDer.size() + sDer.size())};
  der.insert(der.end(), rDer.begin(), rDer.end());
  der.insert(der.end(), sDer.begin(), sDer.end());
  return der;
}

void assertEncoded(const util::Bytes& expected, util::ByteSpan actual) {
  TEST_ASSERT_EQUAL_size_t(expected.size(), actual.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected.data(), actual.data, expected.size());
}

void assertType(cbor::Type expected, cbor::Type actual) {
  TEST_ASSERT_EQUAL_INT(static_cast<int>(expected), static_cast<int>(actual));
}

void assertRejected(util::ByteSpan input) {
  cbor::Reader reader(input);
  cbor::Type type = cbor::Type::Null;
  TEST_ASSERT_FALSE(reader.next(type));
}

util::ByteSpan textSpan(const char* value) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(value),
                        std::strlen(value));
}

std::string textString(util::ByteSpan value) {
  return std::string(reinterpret_cast<const char*>(value.data), value.size);
}

// Wraps an already-encoded CBOR parameters map in {1: command, 2: params}.
util::Bytes requestWithCommand(uint8_t command, const util::Bytes& params) {
  uint8_t encodedCommand[4];
  cbor::Writer writer(encodedCommand, sizeof(encodedCommand));
  TEST_ASSERT_TRUE(writer.writeUint(command));
  const util::ByteSpan raw = writer.result();

  util::Bytes request = {0xA2, 0x01};
  request.insert(request.end(), raw.data, raw.data + raw.size);
  request.push_back(0x02);
  request.insert(request.end(), params.begin(), params.end());
  return request;
}

class CountingAuthenticator : public fido2::Authenticator {
 public:
  CountingAuthenticator(crypto::Crypto& crypto, storage::CredentialStore& store,
                        ui::Ui& ui)
      : fido2::Authenticator(crypto, store, ui),
        makeCredentialCalls(0),
        getAssertionCalls(0),
        clientPinCalls(0) {}

  ctap::Status makeCredential(const ctap::MakeCredentialRequest& request,
                              util::Bytes&) override {
    ++makeCredentialCalls;
    algorithms = request.algorithms;
    return ctap::Status::OK;
  }

  ctap::Status getAssertion(const ctap::GetAssertionRequest&,
                            util::Bytes&) override {
    ++getAssertionCalls;
    return ctap::Status::OK;
  }

  ctap::Status clientPin(const ctap::ClientPinRequest&, util::Bytes&) override {
    ++clientPinCalls;
    return ctap::Status::OK;
  }

  int makeCredentialCalls;
  int getAssertionCalls;
  int clientPinCalls;
  std::vector<int64_t> algorithms;
};

class RecordingAccountManager final : public settings::AccountManager {
 public:
  std::vector<settings::AccountEntry> entries;
  int listCalls = 0;
  int eraseCalls = 0;
  int eraseAllCalls = 0;
  uint32_t erasedSlot = 0;
  bool listOk = true;

  bool list(std::vector<settings::AccountEntry>& out) override {
    ++listCalls;
    if (!listOk) {
      return false;
    }
    out = entries;
    return true;
  }
  bool erase(uint32_t slot) override {
    ++eraseCalls;
    erasedSlot = slot;
    return true;
  }
  bool eraseAll() override {
    ++eraseAllCalls;
    return true;
  }
};

}  // namespace

void test_harness_alive(void) {
  TEST_ASSERT_EQUAL_INT(2, 1 + 1);
}

void test_secure_clear_zeroizes_bytes(void) {
  util::Bytes secret(32, 0xA5);
  uint8_t* raw = secret.data();
  util::secureClear(secret);
  TEST_ASSERT_TRUE(secret.empty());
  for (size_t i = 0; i < 32; ++i) {
    TEST_ASSERT_EQUAL_HEX8(0, raw[i]);
  }
}

void test_constant_time_equal_compares_content_and_size(void) {
  const uint8_t left[] = {1, 2, 3};
  const uint8_t same[] = {1, 2, 3};
  const uint8_t different[] = {1, 2, 4};
  TEST_ASSERT_TRUE(util::constantTimeEqual(
      util::ByteSpan(left, 3), util::ByteSpan(same, 3)));
  TEST_ASSERT_FALSE(util::constantTimeEqual(
      util::ByteSpan(left, 3), util::ByteSpan(different, 3)));
  TEST_ASSERT_FALSE(util::constantTimeEqual(
      util::ByteSpan(left, 3), util::ByteSpan(same, 2)));
  TEST_ASSERT_FALSE(util::constantTimeEqual(
      util::ByteSpan(), util::ByteSpan(same, 3)));
}

void test_cbor_unsigned_boundaries(void) {
  struct Case {
    uint64_t value;
    util::Bytes encoded;
  };
  const Case cases[] = {
      {0, {0x00}},
      {23, {0x17}},
      {24, {0x18, 0x18}},
      {255, {0x18, 0xFF}},
      {256, {0x19, 0x01, 0x00}},
  };

  for (const Case& c : cases) {
    uint8_t buf[16];
    cbor::Writer writer(buf, sizeof(buf));
    TEST_ASSERT_TRUE(writer.writeUint(c.value));
    assertEncoded(c.encoded, writer.result());

    cbor::Reader reader(writer.result());
    cbor::Type type = cbor::Type::Null;
    TEST_ASSERT_TRUE(reader.next(type));
    assertType(cbor::Type::Uint, type);
    uint64_t decoded = 0;
    TEST_ASSERT_TRUE(reader.readUint(decoded));
    TEST_ASSERT_EQUAL_UINT64(c.value, decoded);
    TEST_ASSERT_TRUE(reader.done());
  }
}

void test_cbor_negative_boundaries(void) {
  struct Case {
    int64_t value;
    util::Bytes encoded;
  };
  const Case cases[] = {
      {-1, {0x20}},
      {-24, {0x37}},
      {-25, {0x38, 0x18}},
  };

  for (const Case& c : cases) {
    uint8_t buf[16];
    cbor::Writer writer(buf, sizeof(buf));
    TEST_ASSERT_TRUE(writer.writeInt(c.value));
    assertEncoded(c.encoded, writer.result());

    cbor::Reader reader(writer.result());
    cbor::Type type = cbor::Type::Null;
    TEST_ASSERT_TRUE(reader.next(type));
    assertType(cbor::Type::Nint, type);
    uint64_t raw = 0;
    TEST_ASSERT_FALSE(reader.readUint(raw));  // Nint must not decode as Uint.
    int64_t decoded = 0;
    TEST_ASSERT_TRUE(reader.readInt(decoded));
    TEST_ASSERT_EQUAL_INT64(c.value, decoded);
    TEST_ASSERT_TRUE(reader.done());
  }

  uint8_t buf[16];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.writeInt(42));
  assertEncoded(util::Bytes{0x18, 0x2A}, writer.result());

  cbor::Reader reader(writer.result());
  cbor::Type type = cbor::Type::Null;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Uint, type);
  int64_t decoded = 0;
  TEST_ASSERT_TRUE(reader.readInt(decoded));
  TEST_ASSERT_EQUAL_INT64(42, decoded);
  TEST_ASSERT_TRUE(reader.done());
}

void test_cbor_bytes_and_text(void) {
  util::Bytes payload(64);
  for (size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<uint8_t>(i);
  }

  uint8_t buf[128];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.writeBytes(spanOf(payload)));

  util::ByteSpan encoded = writer.result();
  TEST_ASSERT_EQUAL_size_t(66, encoded.size);
  TEST_ASSERT_EQUAL_UINT8(0x58, encoded.data[0]);  // Byte string, 1-byte length.
  TEST_ASSERT_EQUAL_UINT8(0x40, encoded.data[1]);  // 64 bytes.
  TEST_ASSERT_EQUAL_UINT8_ARRAY(payload.data(), encoded.data + 2, payload.size());

  cbor::Reader reader(encoded);
  cbor::Type type = cbor::Type::Null;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Bytes, type);
  util::ByteSpan decoded;
  TEST_ASSERT_TRUE(reader.readBytes(decoded));
  TEST_ASSERT_EQUAL_size_t(payload.size(), decoded.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(payload.data(), decoded.data, payload.size());
  TEST_ASSERT_TRUE(reader.done());

  const char* text = "example.com";
  const util::ByteSpan textBytes =
      spanOf(reinterpret_cast<const uint8_t*>(text), 11);

  uint8_t textBuf[32];
  cbor::Writer textWriter(textBuf, sizeof(textBuf));
  TEST_ASSERT_TRUE(textWriter.writeText(textBytes));

  util::ByteSpan textEncoded = textWriter.result();
  TEST_ASSERT_EQUAL_size_t(12, textEncoded.size);
  TEST_ASSERT_EQUAL_UINT8(0x6B, textEncoded.data[0]);  // Text, 11 bytes.

  cbor::Reader textReader(textEncoded);
  TEST_ASSERT_TRUE(textReader.next(type));
  assertType(cbor::Type::Text, type);
  util::ByteSpan textDecoded;
  TEST_ASSERT_TRUE(textReader.readText(textDecoded));
  TEST_ASSERT_EQUAL_size_t(11, textDecoded.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(textBytes.data, textDecoded.data, 11);
  TEST_ASSERT_TRUE(textReader.done());
}

void test_cbor_nested_map(void) {
  const util::Bytes twoBytes = {0x01, 0x02};

  uint8_t buf[32];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(2));
  TEST_ASSERT_TRUE(writer.writeUint(1));       // key 1
  TEST_ASSERT_TRUE(writer.beginArray(2));      // value [2, 3]
  TEST_ASSERT_TRUE(writer.writeUint(2));
  TEST_ASSERT_TRUE(writer.writeUint(3));
  TEST_ASSERT_TRUE(writer.writeUint(4));       // key 4
  TEST_ASSERT_TRUE(writer.writeBytes(spanOf(twoBytes)));  // value h'0102'

  const util::Bytes expected = {0xA2, 0x01, 0x82, 0x02, 0x03,
                                0x04, 0x42, 0x01, 0x02};
  assertEncoded(expected, writer.result());

  cbor::Reader reader(writer.result());
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Map, type);
  TEST_ASSERT_TRUE(reader.enterMap(count));
  TEST_ASSERT_EQUAL_size_t(2, count);

  uint64_t key = 0;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Uint, type);
  TEST_ASSERT_TRUE(reader.readUint(key));
  TEST_ASSERT_EQUAL_UINT64(1, key);

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Array, type);
  TEST_ASSERT_TRUE(reader.enterArray(count));
  TEST_ASSERT_EQUAL_size_t(2, count);

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Uint, type);
  TEST_ASSERT_TRUE(reader.readUint(key));
  TEST_ASSERT_EQUAL_UINT64(2, key);

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Uint, type);
  TEST_ASSERT_TRUE(reader.skip());  // Skip the scalar 3.

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Uint, type);
  TEST_ASSERT_TRUE(reader.readUint(key));
  TEST_ASSERT_EQUAL_UINT64(4, key);

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Bytes, type);
  util::ByteSpan bytes;
  TEST_ASSERT_TRUE(reader.readBytes(bytes));
  TEST_ASSERT_EQUAL_size_t(2, bytes.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(twoBytes.data(), bytes.data, 2);

  TEST_ASSERT_TRUE(reader.done());
}

void test_cbor_rejects_duplicate_map_keys(void) {
  const util::Bytes flat = {0xA2, 0x61, 'a', 0x01, 0x61, 'a', 0x02};
  cbor::Reader flatReader(spanOf(flat));
  size_t count = 0;
  TEST_ASSERT_FALSE(flatReader.enterMap(count));

  const util::Bytes nested = {0xA1, 0x61, 'k', 0xA2, 0x61, 'a', 0x01,
                              0x61, 'a', 0x02};
  cbor::Reader nestedReader(spanOf(nested));
  TEST_ASSERT_TRUE(nestedReader.enterMap(count));
  util::ByteSpan key;
  TEST_ASSERT_TRUE(nestedReader.readText(key));
  TEST_ASSERT_EQUAL_size_t(1, key.size);
  TEST_ASSERT_FALSE(nestedReader.enterMap(count));

  uint8_t buf[64];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(17));
  for (uint64_t i = 0; i < 17; ++i) {
    TEST_ASSERT_TRUE(writer.writeUint(i));
    TEST_ASSERT_TRUE(writer.writeUint(0));
  }
  cbor::Reader manyReader(writer.result());
  TEST_ASSERT_FALSE(manyReader.enterMap(count));
}

void test_cbor_rejects_malformed(void) {
  // Truncated unsigned integer (missing low byte).
  const util::Bytes truncatedUint = {0x19, 0x01};
  cbor::Reader uintReader(spanOf(truncatedUint));
  cbor::Type type = cbor::Type::Null;
  TEST_ASSERT_FALSE(uintReader.next(type));

  // Byte string claims 64 bytes, only one present.
  const util::Bytes truncatedBytes = {0x58, 0x40, 0x00};
  assertRejected(spanOf(truncatedBytes));

  // Indefinite-length items are not supported.
  const util::Bytes indefiniteText = {0x7F, 0x61, 0x61, 0xFF};
  assertRejected(spanOf(indefiniteText));
  const util::Bytes indefiniteArray = {0x9F, 0x01, 0xFF};
  assertRejected(spanOf(indefiniteArray));
  const util::Bytes indefiniteMap = {0xBF, 0xFF};
  assertRejected(spanOf(indefiniteMap));

  // Reserved additional-information values 28..30.
  const util::Bytes reservedInfo = {0x1C};
  assertRejected(spanOf(reservedInfo));

  // Empty input has no item.
  assertRejected(util::ByteSpan{});

  // Skipping an array whose declared element count is not present.
  const util::Bytes truncatedArray = {0x82, 0x01};
  cbor::Reader arrayReader(spanOf(truncatedArray));
  TEST_ASSERT_TRUE(arrayReader.next(type));
  assertType(cbor::Type::Array, type);
  size_t count = 0;
  TEST_ASSERT_TRUE(arrayReader.enterArray(count));
  TEST_ASSERT_EQUAL_size_t(2, count);
  TEST_ASSERT_TRUE(arrayReader.skip());
  TEST_ASSERT_FALSE(arrayReader.skip());

  // A well-formed nested array is skipped in one call.
  const util::Bytes nestedArray = {0x82, 0x01, 0x82, 0x02, 0x03};
  cbor::Reader nestedReader(spanOf(nestedArray));
  TEST_ASSERT_TRUE(nestedReader.next(type));
  assertType(cbor::Type::Array, type);
  TEST_ASSERT_TRUE(nestedReader.skip());
  TEST_ASSERT_TRUE(nestedReader.done());
}

void test_cbor_writer_overflow(void) {
  uint8_t buf[2] = {0xEE, 0xEE};
  cbor::Writer writer(buf, sizeof(buf));
  const util::Bytes payload(300, 0xAB);

  TEST_ASSERT_FALSE(writer.writeBytes(spanOf(payload)));
  TEST_ASSERT_EQUAL_size_t(0, writer.result().size);
  TEST_ASSERT_EQUAL_UINT8(0xEE, buf[0]);
  TEST_ASSERT_EQUAL_UINT8(0xEE, buf[1]);

  // The same one-byte payload fits exactly in the two-byte buffer.
  uint8_t exactBuf[2];
  cbor::Writer exactWriter(exactBuf, sizeof(exactBuf));
  const util::Bytes oneByte = {0x7F};
  TEST_ASSERT_TRUE(exactWriter.writeBytes(spanOf(oneByte)));
  assertEncoded(util::Bytes{0x41, 0x7F}, exactWriter.result());
}

void test_cbor_bool_and_null(void) {
  uint8_t buf[8];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginArray(3));
  TEST_ASSERT_TRUE(writer.writeBool(true));
  TEST_ASSERT_TRUE(writer.writeBool(false));
  TEST_ASSERT_TRUE(writer.writeNull());
  assertEncoded(util::Bytes{0x83, 0xF5, 0xF4, 0xF6}, writer.result());

  cbor::Reader reader(writer.result());
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Array, type);
  TEST_ASSERT_TRUE(reader.enterArray(count));
  TEST_ASSERT_EQUAL_size_t(3, count);

  bool flag = false;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Bool, type);
  TEST_ASSERT_TRUE(reader.readBool(flag));
  TEST_ASSERT_TRUE(flag);

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Bool, type);
  TEST_ASSERT_TRUE(reader.readBool(flag));
  TEST_ASSERT_FALSE(flag);

  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Null, type);
  TEST_ASSERT_TRUE(reader.skip());
  TEST_ASSERT_TRUE(reader.done());
}

namespace {

// Returns the next `frameSize`-sized slice of the concatenated frame buffer.
util::ByteSpan nextFrame(const util::Bytes& frames, size_t& offset,
                         size_t frameSize) {
  const size_t remaining = frames.size() - offset;
  const size_t length = remaining < frameSize ? remaining : frameSize;
  util::ByteSpan frame(frames.data() + offset, length);
  offset += length;
  return frame;
}

// Feeds the concatenated splitFrame() output to an assembler, one frame at a
// time. Returns true only when the whole message was assembled.
bool assembleFrames(const util::Bytes& frames, size_t frameSize,
                    fido_ble::FrameAssembler& assembler) {
  if (frames.empty()) {
    return false;
  }
  size_t offset = 0;
  if (!assembler.init(nextFrame(frames, offset, frameSize))) {
    return false;
  }
  while (!assembler.complete()) {
    if (offset >= frames.size()) {
      return false;
    }
    if (!assembler.append(nextFrame(frames, offset, frameSize))) {
      return false;
    }
  }
  return true;
}

util::Bytes patternedBytes(size_t size, size_t step, size_t seed) {
  util::Bytes bytes(size);
  for (size_t i = 0; i < size; ++i) {
    bytes[i] = static_cast<uint8_t>((i * step + seed) & 0xFF);
  }
  return bytes;
}

void assertSameBytes(const util::Bytes& expected, const util::Bytes& actual) {
  TEST_ASSERT_EQUAL_size_t(expected.size(), actual.size());
  if (!expected.empty()) {
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expected.data(), actual.data(),
                                  expected.size());
  }
}

}  // namespace

void test_frame_single_init(void) {
  TEST_ASSERT_EQUAL_UINT8(0x81, fido_ble::CMD_PING);
  TEST_ASSERT_EQUAL_UINT8(0x82, fido_ble::CMD_KEEPALIVE);
  TEST_ASSERT_EQUAL_UINT8(0x83, fido_ble::CMD_MSG);
  TEST_ASSERT_EQUAL_UINT8(0xBE, fido_ble::CMD_CANCEL);
  TEST_ASSERT_EQUAL_UINT8(0xBF, fido_ble::CMD_ERROR);
  TEST_ASSERT_EQUAL_size_t(512, fido_ble::CONTROL_POINT_LENGTH);
  TEST_ASSERT_EQUAL_size_t(4096, fido_ble::MAX_MESSAGE_SIZE);

  const util::Bytes payload = {0x01, 0x02, 0x03};
  util::Bytes frame;
  frame.push_back(static_cast<uint8_t>(0x80 | fido_ble::CMD_MSG));
  frame.push_back(0x00);  // Declared length: 3 bytes, big-endian.
  frame.push_back(0x03);
  frame.insert(frame.end(), payload.begin(), payload.end());

  fido_ble::FrameAssembler assembler;
  TEST_ASSERT_FALSE(assembler.complete());
  TEST_ASSERT_TRUE(assembler.init(spanOf(frame)));
  TEST_ASSERT_TRUE(assembler.complete());
  TEST_ASSERT_EQUAL_UINT8(fido_ble::CMD_MSG, assembler.cmd());
  assertSameBytes(payload, assembler.payload());
}

void test_keepalive_is_framed_as_ctap_ble_message(void) {
  // Windows rejected the old raw `82 02` notification as a malformed first
  // packet. KEEPALIVE is a CTAP BLE command and must use the normal 3-byte
  // initiating-frame header: 0x82 | length 0x0001 | status 0x02.
  const util::Bytes expected = {0x82, 0x00, 0x01, fido_ble::kKeepaliveUpNeeded};
  assertSameBytes(expected,
                  fido_ble::frameKeepalive(fido_ble::kKeepaliveUpNeeded, 20));
}

void test_keepalive_processing_is_framed(void) {
  const util::Bytes expected = {0x82, 0x00, 0x01, fido_ble::kKeepaliveProcessing};
  assertSameBytes(expected,
                  fido_ble::frameKeepalive(fido_ble::kKeepaliveProcessing, 20));

  // Cancellation uses the CTAP status byte, not a UI-invented value.
  TEST_ASSERT_EQUAL_UINT8(ctap::statusCode(ctap::Status::KEEPALIVE_CANCEL),
                          fido_ble::kKeepaliveCancel);
  const util::Bytes canceled = {0x82, 0x00, 0x01, 0x2D};
  assertSameBytes(canceled,
                  fido_ble::frameKeepalive(fido_ble::kKeepaliveCancel, 20));
}

void test_frame_multi_fragment(void) {
  const util::Bytes payload = patternedBytes(700, 7, 1);
  const size_t frameSize = 20;
  const util::Bytes frames =
      fido_ble::splitFrame(fido_ble::CMD_MSG, spanOf(payload), frameSize);

  // Init frame: 3-byte header + 17 payload bytes; then 19-byte continuations
  // (35 full frames plus a final 18-byte one).
  TEST_ASSERT_EQUAL_size_t(20 + 35 * 20 + 19, frames.size());

  fido_ble::FrameAssembler assembler;
  TEST_ASSERT_TRUE(assembleFrames(frames, frameSize, assembler));
  TEST_ASSERT_TRUE(assembler.complete());
  TEST_ASSERT_EQUAL_UINT8(fido_ble::CMD_MSG, assembler.cmd());
  assertSameBytes(payload, assembler.payload());
}

void test_frame_seq_wrap(void) {
  // A continuation sequence must reach 0x7f and wrap to 0x00, which needs more
  // than 128 continuation frames (one payload byte per frame is the minimum).
  const size_t frameSize = 16;
  const util::Bytes payload = patternedBytes(2000, 3, 0);
  const util::Bytes frames =
      fido_ble::splitFrame(fido_ble::CMD_MSG, spanOf(payload), frameSize);

  // 13 init payload bytes, then 133 continuations: 132 full 16-byte frames
  // plus a final 8-byte frame carrying the last 7 payload bytes.
  TEST_ASSERT_EQUAL_size_t(frameSize + 132 * frameSize + 8, frames.size());
  TEST_ASSERT_EQUAL_UINT8(0x7F, frames[frameSize + 127 * frameSize]);
  TEST_ASSERT_EQUAL_UINT8(0x00, frames[frameSize + 128 * frameSize]);
  TEST_ASSERT_EQUAL_UINT8(0x01, frames[frameSize + 129 * frameSize]);

  fido_ble::FrameAssembler assembler;
  TEST_ASSERT_TRUE(assembleFrames(frames, frameSize, assembler));
  TEST_ASSERT_TRUE(assembler.complete());
  assertSameBytes(payload, assembler.payload());
}

void test_frame_reject_oversize(void) {
  fido_ble::FrameAssembler assembler;

  // Declared length MAX_MESSAGE_SIZE + 1 (4097 = 0x1001) exceeds the default.
  const util::Bytes oneTooBig = {0x83, 0x10, 0x01};
  TEST_ASSERT_FALSE(assembler.init(spanOf(oneTooBig)));
  TEST_ASSERT_FALSE(assembler.complete());

  // The largest representable 16-bit length is rejected as well.
  const util::Bytes maxLength = {0x83, 0xFF, 0xFF};
  TEST_ASSERT_FALSE(assembler.init(spanOf(maxLength)));

  // A frame larger than the 512-byte control point is rejected.
  util::Bytes bigFrame(fido_ble::CONTROL_POINT_LENGTH + 1, 0x00);
  bigFrame[0] = 0x83;
  bigFrame[1] = 0x00;
  bigFrame[2] = 0x01;
  TEST_ASSERT_FALSE(assembler.init(spanOf(bigFrame)));

  // The maximum message size itself is accepted (partial, not complete yet).
  const util::Bytes exactMax = {0x83, 0x10, 0x00};  // 4096
  TEST_ASSERT_TRUE(assembler.init(spanOf(exactMax)));
  TEST_ASSERT_FALSE(assembler.complete());
  TEST_ASSERT_EQUAL_size_t(0, assembler.payload().size());

  // Custom limits are honoured.
  fido_ble::FrameAssembler small(8);
  const util::Bytes nine = {0x83, 0x00, 0x09};
  TEST_ASSERT_FALSE(small.init(spanOf(nine)));
  const util::Bytes eight = {0x83, 0x00, 0x08};
  TEST_ASSERT_TRUE(small.init(spanOf(eight)));
  TEST_ASSERT_FALSE(small.complete());
}

void test_frame_reject_bad_continuation(void) {
  fido_ble::FrameAssembler assembler;
  const util::Bytes continuation = {0x00, 0xAA, 0xBB};

  // Nothing to continue before init().
  TEST_ASSERT_FALSE(assembler.append(spanOf(continuation)));

  // init declares 10 bytes but only 3 arrive.
  const util::Bytes init = {0x83, 0x00, 0x0A, 0x01, 0x02, 0x03};
  TEST_ASSERT_TRUE(assembler.init(spanOf(init)));
  TEST_ASSERT_FALSE(assembler.complete());
  TEST_ASSERT_EQUAL_size_t(3, assembler.payload().size());

  // A wrong sequence number is rejected and does not corrupt the message.
  const util::Bytes wrongSeq = {0x05, 0xAA};
  TEST_ASSERT_FALSE(assembler.append(spanOf(wrongSeq)));
  TEST_ASSERT_EQUAL_size_t(3, assembler.payload().size());

  // The expected sequence number is accepted.
  TEST_ASSERT_TRUE(assembler.append(spanOf(continuation)));
  TEST_ASSERT_EQUAL_size_t(5, assembler.payload().size());

  // Remaining 5 bytes arrive with seq 1.
  const util::Bytes rest = {0x01, 0x04, 0x05, 0x06, 0x07, 0x08};
  TEST_ASSERT_TRUE(assembler.append(spanOf(rest)));
  TEST_ASSERT_TRUE(assembler.complete());
  TEST_ASSERT_EQUAL_size_t(10, assembler.payload().size());
  TEST_ASSERT_EQUAL_UINT8(0x08, assembler.payload()[9]);

  // A continuation after completion is rejected.
  TEST_ASSERT_FALSE(assembler.append(spanOf(continuation)));

  // reset() clears the assembled state and allows a fresh message.
  assembler.reset();
  TEST_ASSERT_FALSE(assembler.complete());
  TEST_ASSERT_FALSE(assembler.append(spanOf(continuation)));
  TEST_ASSERT_TRUE(assembler.init(spanOf(init)));
}

void test_frame_split_roundtrip(void) {
  const size_t sizes[] = {0, 1, 3, 19, 20, 511, 512, 513, 4096};
  const uint8_t cmds[] = {fido_ble::CMD_MSG, fido_ble::CMD_CANCEL};
  const size_t frameSize = 20;

  for (size_t c = 0; c < sizeof(cmds) / sizeof(cmds[0]); ++c) {
    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); ++s) {
      const util::Bytes payload = patternedBytes(sizes[s], 13, 5);
      const util::Bytes frames =
          fido_ble::splitFrame(cmds[c], spanOf(payload), frameSize);

      fido_ble::FrameAssembler assembler;
      TEST_ASSERT_TRUE(assembleFrames(frames, frameSize, assembler));
      TEST_ASSERT_TRUE(assembler.complete());
      TEST_ASSERT_EQUAL_UINT8(cmds[c], assembler.cmd());
      assertSameBytes(payload, assembler.payload());
    }
  }

  // A frame size too small to carry even one payload byte yields no frames.
  const util::Bytes three = {0x01, 0x02, 0x03};
  TEST_ASSERT_EQUAL_size_t(
      0, fido_ble::splitFrame(fido_ble::CMD_MSG, spanOf(three), 3).size());
  TEST_ASSERT_EQUAL_size_t(
      0, fido_ble::splitFrame(fido_ble::CMD_MSG, spanOf(three), 2).size());

  // Splitting never produces frames the assembler would reject.
  const util::Bytes tooLarge(fido_ble::MAX_MESSAGE_SIZE + 1, 0x00);
  TEST_ASSERT_EQUAL_size_t(
      0, fido_ble::splitFrame(fido_ble::CMD_MSG, spanOf(tooLarge), frameSize)
             .size());
  TEST_ASSERT_EQUAL_size_t(
      0, fido_ble::splitFrame(fido_ble::CMD_MSG, spanOf(three),
                              fido_ble::CONTROL_POINT_LENGTH + 1)
             .size());
}

void test_crypto_fake_contract(void) {
  crypto::FakeCrypto fake;

  // random(32) returns a buffer of the requested size.
  const util::Bytes randomBytes = fake.random(32);
  TEST_ASSERT_EQUAL_size_t(32, randomBytes.size());

  // AES-GCM encrypt/decrypt roundtrip restores the plaintext.
  const util::Bytes key(16, 0x42);
  const util::Bytes iv(12, 0x24);
  const util::Bytes plaintext(16, 0x5A);
  const util::Bytes ciphertext = fake.aesGcmEncrypt(
      spanOf(key), spanOf(iv), util::ByteSpan{}, spanOf(plaintext));
  // Ciphertext || 16-byte tag.
  TEST_ASSERT_EQUAL_size_t(32, ciphertext.size());

  util::Bytes decrypted;
  const bool decryptOk =
      fake.aesGcmDecrypt(spanOf(key), spanOf(iv), util::ByteSpan{}, spanOf(ciphertext), decrypted);
  TEST_ASSERT_TRUE(decryptOk);
  assertSameBytes(plaintext, decrypted);

  // A modified tag must not decrypt as the original plaintext.
  util::Bytes tampered(ciphertext);
  tampered[tampered.size() - 1] ^= 0x01;
  TEST_ASSERT_FALSE(fake.aesGcmDecrypt(spanOf(key), spanOf(iv),
                                       util::ByteSpan{}, spanOf(tampered),
                                       decrypted));

  // Key generation and ECDH return the contract's fixed-size buffers.
  util::Bytes priv;
  util::Bytes pub;
  TEST_ASSERT_TRUE(fake.p256KeyPair(priv, pub));
  TEST_ASSERT_EQUAL_size_t(32, priv.size());
  TEST_ASSERT_EQUAL_size_t(65, pub.size());
  util::Bytes shared;
  TEST_ASSERT_TRUE(fake.ecdhP256(spanOf(priv), spanOf(pub), shared));
  TEST_ASSERT_EQUAL_size_t(32, shared.size());

  // ECDSA P-256 sign produces a non-empty signature.
  const util::Bytes hash32(32, 0x11);
  util::Bytes sig;
  const bool signOk = fake.ecdsaSignP256(spanOf(priv), spanOf(hash32), sig);
  TEST_ASSERT_TRUE(signOk);
  TEST_ASSERT_TRUE(sig.size() > 0);
}

namespace {

storage::CredentialRecord sampleCredential(const util::Bytes& key,
                                           const util::Bytes& id,
                                           const std::string& rpId,
                                           const std::string& userName) {
  storage::CredentialRecord record;
  record.credentialId = id;
  record.privateKey = key;
  record.rpId = rpId;
  record.userName = userName;
  record.userDisplayName = userName + " Display";
  record.userId = util::Bytes{0x10, 0x20, 0x30};
  record.signCount = 7;
  record.discoverable = true;
  return record;
}

// Simulates an NVS write error for `pin_state` while keeping every other key
// writable, so a reopened store can be checked for a bypass.
class PinStateWriteFailureBackend : public storage::StorageBackend {
 public:
  explicit PinStateWriteFailureBackend(storage::MemoryStorageBackend& inner)
      : rejectPinState(false), inner_(inner) {}

  bool exists(const char* key) const override { return inner_.exists(key); }

  bool read(const char* key, util::Bytes& value) const override {
    return inner_.read(key, value);
  }

  bool write(const char* key, util::ByteSpan value) override {
    if (rejectPinState && std::string(key) == "pin_state") {
      return false;
    }
    return inner_.write(key, value);
  }

  bool erase(const char* key) override { return inner_.erase(key); }
  bool eraseAll() override { return inner_.eraseAll(); }

  bool rejectPinState;

 private:
  storage::MemoryStorageBackend& inner_;
};

}  // namespace

void test_credential_id_roundtrip(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes key = patternedBytes(32, 5, 3);
  const util::Bytes id = store.makeCredentialId(spanOf(key));
  TEST_ASSERT_EQUAL_size_t(14 + 32 + 8 + 16, id.size());
  TEST_ASSERT_EQUAL_UINT8(0x01, id[0]);  // Marker.
  TEST_ASSERT_EQUAL_UINT8(0x01, id[1]);  // Version.

  util::Bytes unwrapped;
  TEST_ASSERT_TRUE(store.unwrapCredentialId(spanOf(id), unwrapped));
  assertSameBytes(key, unwrapped);

  // A fresh store over the same backend reads the persisted device secret.
  storage::CredentialStore reopened(fake, backend);
  TEST_ASSERT_TRUE(reopened.init());
  util::Bytes reopenedKey;
  TEST_ASSERT_TRUE(reopened.unwrapCredentialId(spanOf(id), reopenedKey));
  assertSameBytes(key, reopenedKey);
}

void test_credential_id_tamper(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes key = patternedBytes(32, 9, 1);
  const util::Bytes id = store.makeCredentialId(spanOf(key));
  util::Bytes unwrapped;

  util::Bytes tamperedCiphertext(id);
  tamperedCiphertext[20] ^= 0x01;
  TEST_ASSERT_FALSE(
      store.unwrapCredentialId(spanOf(tamperedCiphertext), unwrapped));
  TEST_ASSERT_EQUAL_size_t(0, unwrapped.size());

  util::Bytes tamperedTag(id);
  tamperedTag[tamperedTag.size() - 1] ^= 0x80;
  TEST_ASSERT_FALSE(store.unwrapCredentialId(spanOf(tamperedTag), unwrapped));

  util::Bytes tamperedVersion(id);
  tamperedVersion[1] = 0x02;
  TEST_ASSERT_FALSE(store.unwrapCredentialId(spanOf(tamperedVersion), unwrapped));

  util::Bytes truncated(id.begin(), id.end() - 1);
  TEST_ASSERT_FALSE(store.unwrapCredentialId(spanOf(truncated), unwrapped));
  TEST_ASSERT_FALSE(store.unwrapCredentialId(util::ByteSpan{}, unwrapped));
}

void test_save_load_resident(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes key = patternedBytes(32, 3, 7);
  const util::Bytes id = store.makeCredentialId(spanOf(key));
  const storage::CredentialRecord expected =
      sampleCredential(key, id, "example.com", "alice");
  TEST_ASSERT_TRUE(store.save(expected));

  storage::CredentialRecord loaded;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(id), loaded));
  assertSameBytes(expected.credentialId, loaded.credentialId);
  assertSameBytes(expected.privateKey, loaded.privateKey);
  TEST_ASSERT_EQUAL_STRING("example.com", loaded.rpId.c_str());
  TEST_ASSERT_EQUAL_STRING("alice", loaded.userName.c_str());
  TEST_ASSERT_EQUAL_STRING("alice Display", loaded.userDisplayName.c_str());
  assertSameBytes(expected.userId, loaded.userId);
  TEST_ASSERT_EQUAL_UINT32(7, loaded.signCount);
  TEST_ASSERT_TRUE(loaded.discoverable);

  const util::Bytes unknownId = {0xDE, 0xAD};
  TEST_ASSERT_FALSE(store.loadByCredentialId(spanOf(unknownId), loaded));

  // The private key stays encrypted and decryptable by a fresh store instance.
  storage::CredentialStore reopened(fake, backend);
  TEST_ASSERT_TRUE(reopened.init());
  storage::CredentialRecord reopenedRecord;
  TEST_ASSERT_TRUE(reopened.loadByCredentialId(spanOf(id), reopenedRecord));
  assertSameBytes(expected.privateKey, reopenedRecord.privateKey);
  assertSameBytes(expected.credentialId, reopenedRecord.credentialId);
}

void test_credentialstore_private_key_copies_are_wiped(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes keyA = wipeTestKey(1);
  const util::Bytes keyB = wipeTestKey(2);
  const util::Bytes rpHash = fake.sha256(textSpan("example.com"));
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA), spanOf(rpHash));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB), spanOf(rpHash));
  TEST_ASSERT_TRUE(idA.size() > 0);
  TEST_ASSERT_TRUE(idB.size() > 0);
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyA, idA, "example.com", "alice")));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyB, idB, "example.com", "bob")));

  beginWipeProbe(spanOf(keyA));
  const util::Bytes made = store.makeCredentialId(spanOf(keyA), spanOf(rpHash));
  const size_t makeLeaks = endWipeProbe();
  TEST_ASSERT_EQUAL_size_t(0, makeLeaks);
  TEST_ASSERT_TRUE(made.size() > 0);

  util::Bytes unwrapped;
  beginWipeProbe(spanOf(keyA));
  const bool unwrapOk =
      store.unwrapCredentialId(spanOf(made), spanOf(rpHash), unwrapped);
  const size_t unwrapLeaks = endWipeProbe();
  TEST_ASSERT_TRUE(unwrapOk);
  TEST_ASSERT_EQUAL_size_t(0, unwrapLeaks);
  assertSameBytes(keyA, unwrapped);
  util::secureClear(unwrapped);

  storage::CredentialRecord loaded;
  beginWipeProbe(spanOf(keyB));
  const bool loadOk = store.loadByCredentialId(spanOf(idB), loaded);
  const size_t loadLeaks = endWipeProbe();
  TEST_ASSERT_TRUE(loadOk);
  TEST_ASSERT_EQUAL_size_t(0, loadLeaks);
  assertSameBytes(keyB, loaded.privateKey);
  util::secureClear(loaded.privateKey);

  const util::Bytes unknownId = {0x01, 0x02};
  storage::CredentialRecord missing;
  beginWipeProbe(spanOf(keyA));
  const bool missingOk = store.loadByCredentialId(spanOf(unknownId), missing);
  const size_t missingLeaks = endWipeProbe();
  TEST_ASSERT_FALSE(missingOk);
  TEST_ASSERT_EQUAL_size_t(0, missingLeaks);

  std::vector<storage::CredentialRecord> records;
  beginWipeProbe(spanOf(keyA));
  const bool findOk = store.findByRpId("example.com", records);
  const size_t findLeaks = endWipeProbe();
  TEST_ASSERT_TRUE(findOk);
  TEST_ASSERT_EQUAL_size_t(0, findLeaks);
  TEST_ASSERT_EQUAL_size_t(2, records.size());
  for (size_t i = 0; i < records.size(); ++i) {
    util::secureClear(records[i].privateKey);
  }
}

void test_credentialstore_list_and_erase_compacts(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes keyA = patternedBytes(32, 21, 1);
  const util::Bytes keyB = patternedBytes(32, 21, 2);
  const util::Bytes keyC = patternedBytes(32, 21, 3);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  const util::Bytes idC = store.makeCredentialId(spanOf(keyC));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyA, idA, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "b.example", "bob")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyC, idC, "c.example", "carol")));

  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(3, listed.size());
  TEST_ASSERT_EQUAL_UINT32(1, listed[1].slot);
  TEST_ASSERT_EQUAL_STRING("bob", listed[1].userName.c_str());

  TEST_ASSERT_TRUE(store.eraseCredential(1));
  listed.clear();
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(2, listed.size());
  TEST_ASSERT_EQUAL_UINT32(0, listed[0].slot);
  TEST_ASSERT_EQUAL_UINT32(1, listed[1].slot);
  TEST_ASSERT_EQUAL_STRING("alice", listed[0].userName.c_str());
  TEST_ASSERT_EQUAL_STRING("carol", listed[1].userName.c_str());

  storage::CredentialRecord loaded;
  TEST_ASSERT_FALSE(store.loadByCredentialId(spanOf(idB), loaded));
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idC), loaded));
}

void test_credentialstore_delete_recovery_replays_before_move(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes keyA = patternedBytes(32, 44, 1);
  const util::Bytes keyB = patternedBytes(32, 44, 2);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyA, idA, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "b.example", "bob")));

  // Simulate power loss after the recovery marker was written, before the
  // last record was copied into the deleted slot.
  util::Bytes marker(10, 0);
  marker[0] = 2;
  marker[1] = 0;
  marker[9] = 1;
  TEST_ASSERT_TRUE(backend.write("delete_recovery", spanOf(marker)));

  storage::CredentialStore reopened(fake, backend);
  TEST_ASSERT_TRUE(reopened.init());
  storage::CredentialRecord loaded;
  TEST_ASSERT_TRUE(reopened.loadByCredentialId(spanOf(idB), loaded));
  TEST_ASSERT_FALSE(reopened.loadByCredentialId(spanOf(idA), loaded));
  uint32_t count = 0;
  TEST_ASSERT_TRUE(reopened.count(count));
  TEST_ASSERT_EQUAL_UINT32(1, count);
  TEST_ASSERT_FALSE(backend.exists("delete_recovery"));
}

class MissingKeyReadFailureBackend : public storage::MemoryStorageBackend {
 public:
  bool failCount = false;
  bool failCounter = false;

  bool read(const char* key, util::Bytes& value) const override {
    if (failCount && key != nullptr && std::string(key) == "cred_count") {
      return false;
    }
    if (failCounter && key != nullptr && key[0] == 'n') {
      return false;
    }
    return storage::MemoryStorageBackend::read(key, value);
  }
};

class RecordReadFailureBackend : public MissingKeyReadFailureBackend {
 public:
  bool failCred0 = false;

  bool read(const char* key, util::Bytes& value) const override {
    if (failCred0 && key != nullptr && std::string(key) == "cred_0") {
      return false;
    }
    return MissingKeyReadFailureBackend::read(key, value);
  }
};

void test_nvs_alias_and_empty_value_rules(void) {
  char alias[16];
  TEST_ASSERT_EQUAL_size_t(15, storage::kMaxNvsKeyLength);
  TEST_ASSERT_EQUAL_STRING("cred_0",
                           storage::nvsKeyFor("cred_0", alias, sizeof(alias)));

  const char* first =
      storage::nvsKeyFor("pin_state_mirror", alias, sizeof(alias));
  TEST_ASSERT_NOT_NULL(first);
  TEST_ASSERT_EQUAL_size_t(13, std::strlen(first));
  TEST_ASSERT_EQUAL_CHAR('L', first[0]);
  for (size_t i = 1; i < 13; ++i) {
    TEST_ASSERT_TRUE(std::isxdigit(static_cast<unsigned char>(first[i])));
  }
  char secondAlias[16];
  TEST_ASSERT_EQUAL_STRING(
      first, storage::nvsKeyFor("pin_state_mirror", secondAlias,
                                sizeof(secondAlias)));

  TEST_ASSERT_NULL(storage::nvsKeyFor(nullptr, alias, sizeof(alias)));
  TEST_ASSERT_NULL(storage::nvsKeyFor("", alias, sizeof(alias)));
  const util::Bytes empty;
  const util::Bytes one{0x01};
  TEST_ASSERT_FALSE(storage::nvsValueWritable(spanOf(empty)));
  TEST_ASSERT_TRUE(storage::nvsValueWritable(spanOf(one)));
}

void test_store_failed_count_read_does_not_overwrite_credentials(void) {
  crypto::FakeCrypto fake;
  MissingKeyReadFailureBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes keyA = patternedBytes(32, 23, 1);
  const util::Bytes keyB = patternedBytes(32, 23, 2);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyA, idA, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "b.example", "bob")));

  backend.failCount = true;
  TEST_ASSERT_FALSE(
      store.save(sampleCredential(keyB, idB, "b.example", "bob")));

  backend.failCount = false;
  storage::CredentialRecord loaded;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idA), loaded));
  TEST_ASSERT_EQUAL_STRING("alice", loaded.userName.c_str());
}

// Reports a fixed cred_count value while recording every credential-slot
// access, so an impossible count can be checked without a 4-billion-slot loop.
class FixedCountBackend : public storage::MemoryStorageBackend {
 public:
  explicit FixedCountBackend(const util::Bytes& countRaw) : countRaw_(countRaw) {}

  bool exists(const char* key) const override {
    return std::string(key) == "cred_count" ||
           storage::MemoryStorageBackend::exists(key);
  }

  bool read(const char* key, util::Bytes& value) const override {
    const std::string name(key);
    if (name == "cred_count") {
      value = countRaw_;
      return true;
    }
    if (name.rfind("cred_", 0) == 0) {
      ++slotReads;
    }
    return storage::MemoryStorageBackend::read(key, value);
  }

  bool write(const char* key, util::ByteSpan value) override {
    if (std::string(key).rfind("cred_", 0) == 0) {
      ++slotWrites;
    }
    return storage::MemoryStorageBackend::write(key, value);
  }

  mutable size_t slotReads = 0;
  size_t slotWrites = 0;

 private:
  util::Bytes countRaw_;
};

void test_credentialstore_rejects_oversized_count_without_touching_slots(void) {
  FixedCountBackend backend(util::Bytes{0x00, 0x00, 0x00, 0x1A});  // 26 > 25.
  TEST_ASSERT_TRUE(backend.write("dev_secret",
                                 spanOf(patternedBytes(32, 31, 1))));
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_FALSE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(0, records.size());
  TEST_ASSERT_EQUAL_size_t(0, backend.slotReads);
  TEST_ASSERT_EQUAL_size_t(0, backend.slotWrites);
}

void test_credentialstore_rejects_short_count_value(void) {
  FixedCountBackend backend(util::Bytes{0x00, 0x1A});
  TEST_ASSERT_TRUE(backend.write("dev_secret",
                                 spanOf(patternedBytes(32, 31, 2))));
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_FALSE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(0, backend.slotReads);
}

class SlotWriteRecordingBackend : public storage::MemoryStorageBackend {
 public:
  size_t recordWrites = 0;

  bool write(const char* key, util::ByteSpan value) override {
    const std::string name(key);
    if (name.rfind("cred_", 0) == 0 && name != "cred_count") {
      ++recordWrites;
    }
    return storage::MemoryStorageBackend::write(key, value);
  }
};

void test_credentialstore_save_fails_closed_when_count_missing(void) {
  SlotWriteRecordingBackend backend;
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes keyA = patternedBytes(32, 32, 1);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyA, idA, "a.example", "alice")));
  util::Bytes before;
  TEST_ASSERT_TRUE(backend.read("cred_0", before));

  // Simulate a lost count key while slot 0 still holds a record. A missing
  // count must not be trusted as zero and overwrite the existing credential.
  TEST_ASSERT_TRUE(backend.erase("cred_count"));
  const size_t writesBefore = backend.recordWrites;
  const util::Bytes keyB = patternedBytes(32, 32, 2);
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  TEST_ASSERT_FALSE(
      store.save(sampleCredential(keyB, idB, "b.example", "bob")));
  TEST_ASSERT_EQUAL_size_t(writesBefore, backend.recordWrites);

  util::Bytes after;
  TEST_ASSERT_TRUE(backend.read("cred_0", after));
  assertSameBytes(before, after);

  const util::Bytes countOne = {0x00, 0x00, 0x00, 0x01};
  TEST_ASSERT_TRUE(backend.write("cred_count", spanOf(countOne)));
  storage::CredentialRecord loaded;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idA), loaded));
  TEST_ASSERT_FALSE(store.loadByCredentialId(spanOf(idB), loaded));
}

void test_credentialstore_save_uses_next_free_slot(void) {
  SlotWriteRecordingBackend backend;
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  for (uint32_t i = 1; i <= 2; ++i) {
    const util::Bytes key = patternedBytes(32, 33, i);
    const util::Bytes id = store.makeCredentialId(spanOf(key));
    TEST_ASSERT_TRUE(store.save(sampleCredential(
        key, id, "example.com", "user" + std::to_string(i))));
  }
  util::Bytes slot0Before;
  TEST_ASSERT_TRUE(backend.read("cred_0", slot0Before));

  const size_t writesBefore = backend.recordWrites;
  const util::Bytes keyC = patternedBytes(32, 33, 3);
  const util::Bytes idC = store.makeCredentialId(spanOf(keyC));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyC, idC, "example.com", "user3")));
  TEST_ASSERT_EQUAL_size_t(writesBefore + 1, backend.recordWrites);
  TEST_ASSERT_TRUE(backend.exists("cred_2"));
  util::Bytes slot0After;
  TEST_ASSERT_TRUE(backend.read("cred_0", slot0After));
  assertSameBytes(slot0Before, slot0After);
}

class CredentialWriteFailureBackend : public storage::MemoryStorageBackend {
 public:
  bool rejectCred1 = false;

  bool write(const char* key, util::ByteSpan value) override {
    if (rejectCred1 && key != nullptr && std::string(key) == "cred_1") {
      return false;
    }
    return storage::MemoryStorageBackend::write(key, value);
  }
};

void test_credentialstore_erase_one_survives_write_failure(void) {
  crypto::FakeCrypto fake;
  CredentialWriteFailureBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes keyA = patternedBytes(32, 21, 4);
  const util::Bytes keyB = patternedBytes(32, 21, 5);
  const util::Bytes keyC = patternedBytes(32, 21, 6);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  const util::Bytes idC = store.makeCredentialId(spanOf(keyC));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyA, idA, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "b.example", "bob")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyC, idC, "c.example", "carol")));

  backend.rejectCred1 = true;
  TEST_ASSERT_FALSE(store.eraseCredential(1));

  storage::CredentialRecord loaded;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idA), loaded));
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idB), loaded));
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idC), loaded));
}

class EraseFailureBackend : public storage::MemoryStorageBackend {
 public:
  bool failCred2 = false;

  bool erase(const char* key) override {
    if (failCred2 && key != nullptr && std::string(key) == "cred_2") {
      return false;
    }
    return storage::MemoryStorageBackend::erase(key);
  }
};

void test_credentialstore_erase_one_failed_erase_hides_orphan(void) {
  crypto::FakeCrypto fake;
  EraseFailureBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes keyA = patternedBytes(32, 32, 1);
  const util::Bytes keyB = patternedBytes(32, 32, 2);
  const util::Bytes keyC = patternedBytes(32, 32, 3);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  const util::Bytes idC = store.makeCredentialId(spanOf(keyC));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyA, idA, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "b.example", "bob")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyC, idC, "c.example", "carol")));

  backend.failCred2 = true;
  TEST_ASSERT_FALSE(store.eraseCredential(1));

  util::Bytes count;
  TEST_ASSERT_TRUE(backend.read("cred_count", count));
  TEST_ASSERT_EQUAL_UINT8(2, count[3]);
  storage::CredentialRecord loaded;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idA), loaded));
  TEST_ASSERT_FALSE(store.loadByCredentialId(spanOf(idB), loaded));
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idC), loaded));
  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(2, listed.size());
}

void test_credentialstore_erase_all_preserves_pin_and_secret(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes key = patternedBytes(32, 22, 1);
  const util::Bytes id = store.makeCredentialId(spanOf(key));
  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  TEST_ASSERT_TRUE(store.save(sampleCredential(key, id, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));

  TEST_ASSERT_TRUE(store.eraseCredentials());
  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(0, listed.size());
  TEST_ASSERT_TRUE(store.verifyPin(spanOf(pin)));

  util::Bytes unwrapped;
  TEST_ASSERT_TRUE(store.unwrapCredentialId(spanOf(id), unwrapped));
  assertSameBytes(key, unwrapped);
}

// Seeds every slot with an opaque blob; eraseCredentials() never decrypts.
static void seedAllCredentialSlots(storage::MemoryStorageBackend& backend) {
  const util::Bytes blob{0x01, 0x02, 0x03};
  for (uint32_t i = 0; i < storage::CredentialStore::kMaxCredentials; ++i) {
    TEST_ASSERT_TRUE(
        backend.write(("cred_" + std::to_string(i)).c_str(), spanOf(blob)));
  }
}

static void assertAllCredentialSlotsErased(
    const storage::MemoryStorageBackend& backend) {
  for (uint32_t i = 0; i < storage::CredentialStore::kMaxCredentials; ++i) {
    TEST_ASSERT_FALSE(backend.exists(("cred_" + std::to_string(i)).c_str()));
  }
}

class CountFailureBackend : public storage::MemoryStorageBackend {
 public:
  bool failRead = false;
  bool failWrite = false;

  bool read(const char* key, util::Bytes& value) const override {
    if (failRead && key != nullptr && std::string(key) == "cred_count") {
      return false;
    }
    return storage::MemoryStorageBackend::read(key, value);
  }

  bool write(const char* key, util::ByteSpan value) override {
    if (failWrite && key != nullptr && std::string(key) == "cred_count") {
      return false;
    }
    return storage::MemoryStorageBackend::write(key, value);
  }
};

void test_credentialstore_erase_all_clears_slots_with_corrupt_count(void) {
  CountFailureBackend backend;
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  seedAllCredentialSlots(backend);
  const util::Bytes count{0x00, 0x00, 0x00, 0x01};
  TEST_ASSERT_TRUE(backend.write("cred_count", spanOf(count)));

  TEST_ASSERT_TRUE(store.eraseCredentials());
  assertAllCredentialSlotsErased(backend);
  util::Bytes storedCount;
  TEST_ASSERT_TRUE(backend.read("cred_count", storedCount));
  TEST_ASSERT_EQUAL_size_t(4, storedCount.size());
  TEST_ASSERT_EQUAL_UINT8(0, storedCount[3]);
}

void test_credentialstore_erase_all_ignores_count_read_failure(void) {
  CountFailureBackend backend;
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  seedAllCredentialSlots(backend);
  backend.failRead = true;

  TEST_ASSERT_TRUE(store.eraseCredentials());
  assertAllCredentialSlotsErased(backend);
}

void test_credentialstore_erase_all_reports_count_write_failure(void) {
  CountFailureBackend backend;
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  seedAllCredentialSlots(backend);
  backend.failRead = true;
  backend.failWrite = true;

  TEST_ASSERT_FALSE(store.eraseCredentials());
  assertAllCredentialSlotsErased(backend);
}

class SlotEraseFailureBackend : public storage::MemoryStorageBackend {
 public:
  std::string failKey;
  bool erase(const char* key) override {
    if (key != nullptr && failKey == key) {
      return false;
    }
    return storage::MemoryStorageBackend::erase(key);
  }
};

void test_credentialstore_erase_all_stops_on_slot_failure(void) {
  SlotEraseFailureBackend backend;
  crypto::FakeCrypto fake;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  seedAllCredentialSlots(backend);
  const util::Bytes count{0x00, 0x00, 0x00, 0x03};
  TEST_ASSERT_TRUE(backend.write("cred_count", spanOf(count)));
  backend.failKey = "cred_1";

  TEST_ASSERT_FALSE(store.eraseCredentials());
  TEST_ASSERT_FALSE(backend.exists("cred_0"));
  TEST_ASSERT_TRUE(backend.exists("cred_1"));
  TEST_ASSERT_TRUE(backend.exists("cred_2"));
  util::Bytes storedCount;
  TEST_ASSERT_TRUE(backend.read("cred_count", storedCount));
  const util::Bytes expectedCount = {0x00, 0x00, 0x00, 0x03};
  assertSameBytes(expectedCount, storedCount);
}

void test_credentialstore_list_skips_corrupt_record(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes keyA = patternedBytes(32, 23, 1);
  const util::Bytes keyB = patternedBytes(32, 23, 2);
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyA, store.makeCredentialId(spanOf(keyA)), "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyB, store.makeCredentialId(spanOf(keyB)), "b.example", "bob")));

  const util::Bytes garbage{0x01};
  TEST_ASSERT_TRUE(backend.write("cred_1", spanOf(garbage)));

  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(1, listed.size());
  TEST_ASSERT_EQUAL_UINT32(0, listed[0].slot);
}

void test_find_by_rp_id(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes keyA = patternedBytes(32, 2, 1);
  const util::Bytes keyB = patternedBytes(32, 2, 2);
  const util::Bytes keyC = patternedBytes(32, 2, 3);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  const util::Bytes idC = store.makeCredentialId(spanOf(keyC));

  TEST_ASSERT_TRUE(store.save(
      sampleCredential(keyA, idA, "example.com", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "example.com", "bob")));
  TEST_ASSERT_TRUE(store.save(
      sampleCredential(keyC, idC, "other.example", "carol")));

  std::vector<storage::CredentialRecord> found;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", found));
  TEST_ASSERT_EQUAL_size_t(2, found.size());
  TEST_ASSERT_EQUAL_STRING("alice", found[0].userName.c_str());
  TEST_ASSERT_EQUAL_STRING("bob", found[1].userName.c_str());
  assertSameBytes(idA, found[0].credentialId);
  assertSameBytes(idB, found[1].credentialId);

  found.clear();
  TEST_ASSERT_TRUE(store.findByRpId("other.example", found));
  TEST_ASSERT_EQUAL_size_t(1, found.size());
  TEST_ASSERT_EQUAL_STRING("carol", found[0].userName.c_str());

  found.clear();
  TEST_ASSERT_TRUE(store.findByRpId("missing.example", found));
  TEST_ASSERT_EQUAL_size_t(0, found.size());
}

void test_credentialstore_pin_hash_copies_are_wiped(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  const util::Bytes pinHash = fake.sha256(spanOf(pin));
  TEST_ASSERT_EQUAL_size_t(32, pinHash.size());

  beginWipeProbe(spanOf(pinHash));
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());

  beginWipeProbe(spanOf(pinHash));
  TEST_ASSERT_TRUE(store.verifyPin(spanOf(pin)));
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());
}

void test_pin_retry_lock(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  const util::Bytes wrong = {0x30, 0x30, 0x30, 0x30};
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());
  TEST_ASSERT_FALSE(store.pinBlocked());
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));

  TEST_ASSERT_FALSE(store.verifyPin(spanOf(wrong)));
  TEST_ASSERT_EQUAL_UINT8(7, store.pinRetries());
  TEST_ASSERT_TRUE(store.verifyPin(spanOf(pin)));
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());

  for (int attempt = 0; attempt < 8; ++attempt) {
    TEST_ASSERT_FALSE(store.verifyPin(spanOf(wrong)));
    TEST_ASSERT_EQUAL_UINT8(7 - attempt, store.pinRetries());
  }
  TEST_ASSERT_TRUE(store.pinBlocked());
  TEST_ASSERT_EQUAL_UINT8(0, store.pinRetries());
  TEST_ASSERT_FALSE(store.verifyPin(spanOf(pin)));
  TEST_ASSERT_EQUAL_UINT8(0, store.pinRetries());

  // Retry state and the block survive a reopen.
  storage::CredentialStore reopened(fake, backend);
  TEST_ASSERT_TRUE(reopened.init());
  TEST_ASSERT_TRUE(reopened.pinBlocked());
  TEST_ASSERT_EQUAL_UINT8(0, reopened.pinRetries());
  TEST_ASSERT_FALSE(reopened.verifyPin(spanOf(pin)));
}

void test_factory_reset_clears_all(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  const util::Bytes wrong = {0x30, 0x30, 0x30, 0x30};
  const util::Bytes key = patternedBytes(32, 11, 2);
  const util::Bytes id = store.makeCredentialId(spanOf(key));
  TEST_ASSERT_TRUE(store.save(sampleCredential(key, id, "example.com", "alice")));
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));
  TEST_ASSERT_FALSE(store.verifyPin(spanOf(wrong)));

  TEST_ASSERT_TRUE(store.factoryReset());
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());
  TEST_ASSERT_FALSE(store.pinBlocked());

  std::vector<storage::CredentialRecord> found;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", found));
  TEST_ASSERT_EQUAL_size_t(0, found.size());
  storage::CredentialRecord loaded;
  TEST_ASSERT_FALSE(store.loadByCredentialId(spanOf(id), loaded));
  TEST_ASSERT_FALSE(store.verifyPin(spanOf(pin)));

  // A fresh device secret is created on the next init and usable for new IDs.
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes newId = store.makeCredentialId(spanOf(key));
  util::Bytes unwrapped;
  TEST_ASSERT_TRUE(store.unwrapCredentialId(spanOf(newId), unwrapped));
  assertSameBytes(key, unwrapped);
}

void test_credential_id_rp_binding(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes key = patternedBytes(32, 17, 4);
  const util::Bytes rpHashA = patternedBytes(32, 7, 1);
  const util::Bytes rpHashB = patternedBytes(32, 7, 2);

  const util::Bytes idA =
      store.makeCredentialId(spanOf(key), spanOf(rpHashA));
  const util::Bytes idB =
      store.makeCredentialId(spanOf(key), spanOf(rpHashB));
  TEST_ASSERT_EQUAL_size_t(14 + 32 + 8 + 16, idA.size());
  TEST_ASSERT_EQUAL_size_t(idA.size(), idB.size());
  TEST_ASSERT_TRUE(idA != idB);

  util::Bytes unwrapped;
  TEST_ASSERT_TRUE(
      store.unwrapCredentialId(spanOf(idA), spanOf(rpHashA), unwrapped));
  assertSameBytes(key, unwrapped);

  unwrapped.clear();
  TEST_ASSERT_FALSE(
      store.unwrapCredentialId(spanOf(idA), spanOf(rpHashB), unwrapped));
  TEST_ASSERT_EQUAL_size_t(0, unwrapped.size());
  TEST_ASSERT_TRUE(
      store.unwrapCredentialId(spanOf(idB), spanOf(rpHashB), unwrapped));
  assertSameBytes(key, unwrapped);

  // A short rpIdHash cannot supply the pinned 8-byte binding.
  const util::Bytes shortHash(4, 0xAA);
  TEST_ASSERT_EQUAL_size_t(
      0, store.makeCredentialId(spanOf(key), spanOf(shortHash)).size());
  unwrapped.clear();
  TEST_ASSERT_FALSE(
      store.unwrapCredentialId(spanOf(idA), spanOf(shortHash), unwrapped));
}

void test_pin_persist_failure_fails_closed(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend persisted;
  PinStateWriteFailureBackend failing(persisted);
  storage::CredentialStore store(fake, failing);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  const util::Bytes wrong = {0x30, 0x30, 0x30, 0x30};
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));

  failing.rejectPinState = true;
  TEST_ASSERT_FALSE(store.verifyPin(spanOf(wrong)));
  TEST_ASSERT_TRUE(store.pinBlocked());
  TEST_ASSERT_EQUAL_UINT8(0, store.pinRetries());
  TEST_ASSERT_FALSE(store.verifyPin(spanOf(pin)));

  // Reopening over the underlying normal backend must not revive the PIN.
  storage::CredentialStore reopened(fake, persisted);
  TEST_ASSERT_TRUE(reopened.init());
  TEST_ASSERT_TRUE(reopened.pinBlocked());
  TEST_ASSERT_EQUAL_UINT8(0, reopened.pinRetries());
  TEST_ASSERT_FALSE(reopened.verifyPin(spanOf(pin)));
  TEST_ASSERT_FALSE(reopened.verifyPin(spanOf(wrong)));
}

void test_short_pin_state_locks_device(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  const uint8_t shortState[] = {0x08};
  TEST_ASSERT_TRUE(
      backend.write("pin_state", util::ByteSpan(shortState, sizeof(shortState))));

  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  TEST_ASSERT_TRUE(store.pinBlocked());
  TEST_ASSERT_EQUAL_UINT8(0, store.pinRetries());
}

void test_dev_secret_length_rejected(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  const util::Bytes badSecret(16, 0x5A);
  TEST_ASSERT_TRUE(backend.write("dev_secret", spanOf(badSecret)));

  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_FALSE(store.init());
  util::Bytes stored;
  TEST_ASSERT_TRUE(backend.read("dev_secret", stored));
  assertSameBytes(badSecret, stored);  // Never silently overwritten.

  const util::Bytes key = patternedBytes(32, 3, 1);
  TEST_ASSERT_EQUAL_size_t(0, store.makeCredentialId(spanOf(key)).size());
  util::Bytes unwrapped;
  TEST_ASSERT_FALSE(store.unwrapCredentialId(spanOf(key), unwrapped));
  TEST_ASSERT_FALSE(store.verifyPin(spanOf(key)));
}

void test_dispatch_getinfo_bare_command(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  // Chrome encodes parameterless CTAP2 commands as a bare CBOR uint.
  const util::Bytes request = {0x04};
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          ctap::dispatch(spanOf(request), response, authenticator)));
  TEST_ASSERT_TRUE(response.size() > 0);
}

void test_getinfo_uv_option_is_false(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const util::Bytes request = requestWithCommand(0x04, util::Bytes{0xA0});
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          ctap::dispatch(spanOf(request), response, authenticator)));

  cbor::Reader reader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  TEST_ASSERT_TRUE(reader.next(type));
  TEST_ASSERT_TRUE(reader.enterMap(count));
  bool foundUv = false;
  for (size_t i = 0; i < count; ++i) {
    uint64_t key = 0;
    TEST_ASSERT_TRUE(reader.next(type));
    TEST_ASSERT_TRUE(reader.readUint(key));
    if (key != 0x04) {
      TEST_ASSERT_TRUE(reader.next(type));
      TEST_ASSERT_TRUE(reader.skip());
      continue;
    }
    TEST_ASSERT_TRUE(reader.next(type));
    assertType(cbor::Type::Map, type);
    size_t options = 0;
    TEST_ASSERT_TRUE(reader.enterMap(options));
    for (size_t j = 0; j < options; ++j) {
      TEST_ASSERT_TRUE(reader.next(type));
      util::ByteSpan name;
      TEST_ASSERT_TRUE(reader.readText(name));
      TEST_ASSERT_TRUE(reader.next(type));
      if (textString(name) == "uv") {
        bool value = true;
        TEST_ASSERT_TRUE(reader.readBool(value));
        TEST_ASSERT_FALSE(value);
        foundUv = true;
      } else {
        TEST_ASSERT_TRUE(reader.skip());
      }
    }
  }
  TEST_ASSERT_TRUE(reader.done());
  TEST_ASSERT_TRUE(foundUv);
}

void test_dispatch_command_prefix_clientpin(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  // Windows BLE sends the CTAP command byte before the parameters map:
  // 0x06 || {1: pinUvAuthProtocol=1, 2: getKeyAgreement}.
  const util::Bytes request = {0x06, 0xA2, 0x01, 0x01, 0x02, 0x02};
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          ctap::dispatch(spanOf(request), response, authenticator)));
  TEST_ASSERT_TRUE(response.size() > 0);
}

void test_dispatch_getinfo(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const util::Bytes request = requestWithCommand(0x04, util::Bytes{0xA0});
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          ctap::dispatch(spanOf(request), response, authenticator)));

  cbor::Reader reader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Map, type);
  TEST_ASSERT_TRUE(reader.enterMap(count));

  bool foundVersions = false;
  bool foundTransports = false;
  bool foundAaguid = false;
  bool foundAlgorithm = false;
  uint64_t key = 0;
  for (size_t i = 0; i < count; ++i) {
    TEST_ASSERT_TRUE(reader.next(type));
    TEST_ASSERT_TRUE(reader.readUint(key));
    TEST_ASSERT_TRUE(reader.next(type));
    switch (key) {
      case 0x01: {  // versions
        size_t versions = 0;
        TEST_ASSERT_TRUE(reader.enterArray(versions));
        TEST_ASSERT_EQUAL_size_t(1, versions);
        TEST_ASSERT_TRUE(reader.next(type));
        util::ByteSpan version;
        TEST_ASSERT_TRUE(reader.readText(version));
        TEST_ASSERT_EQUAL_STRING("FIDO_2_0", textString(version).c_str());
        foundVersions = true;
        break;
      }
      case 0x03: {  // aaguid
        util::ByteSpan aaguid;
        TEST_ASSERT_TRUE(reader.readBytes(aaguid));
        TEST_ASSERT_EQUAL_size_t(16, aaguid.size);
        foundAaguid = true;
        break;
      }
      case 0x09: {  // transports
        size_t transports = 0;
        TEST_ASSERT_TRUE(reader.enterArray(transports));
        TEST_ASSERT_EQUAL_size_t(1, transports);
        TEST_ASSERT_TRUE(reader.next(type));
        util::ByteSpan transport;
        TEST_ASSERT_TRUE(reader.readText(transport));
        TEST_ASSERT_EQUAL_STRING("ble", textString(transport).c_str());
        foundTransports = true;
        break;
      }
      case 0x0A: {  // algorithms
        size_t algorithms = 0;
        TEST_ASSERT_TRUE(reader.enterArray(algorithms));
        TEST_ASSERT_EQUAL_size_t(1, algorithms);
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Map, type);
        size_t fields = 0;
        TEST_ASSERT_TRUE(reader.enterMap(fields));
        bool foundAlg = false;
        for (size_t j = 0; j < fields; ++j) {
          TEST_ASSERT_TRUE(reader.next(type));
          util::ByteSpan field;
          TEST_ASSERT_TRUE(reader.readText(field));
          TEST_ASSERT_TRUE(reader.next(type));
          if (textString(field) == "alg") {
            int64_t alg = 0;
            TEST_ASSERT_TRUE(reader.readInt(alg));
            TEST_ASSERT_EQUAL_INT64(-7, alg);
            foundAlg = true;
          } else {
            TEST_ASSERT_TRUE(reader.skip());
          }
        }
        TEST_ASSERT_TRUE(foundAlg);
        foundAlgorithm = true;
        break;
      }
      default:
        TEST_ASSERT_TRUE(reader.skip());
        break;
    }
  }
  TEST_ASSERT_TRUE(reader.done());
  TEST_ASSERT_TRUE(foundVersions);
  TEST_ASSERT_TRUE(foundTransports);
  TEST_ASSERT_TRUE(foundAaguid);
  TEST_ASSERT_TRUE(foundAlgorithm);

  const std::string raw(response.begin(), response.end());
  TEST_ASSERT_EQUAL_size_t(std::string::npos, raw.find("FIDO_2_1"));
}

void test_dispatch_selection(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const auto assertPrompted = [&](int expectedCalls) {
    TEST_ASSERT_EQUAL_INT(expectedCalls, ui.calls);
    TEST_ASSERT_TRUE(ui.lastPrompt == ui::FakeUi::Prompt::Registration);
    TEST_ASSERT_EQUAL_STRING("Select device", ui.lastRpId.c_str());
    TEST_ASSERT_TRUE(ui.statuses.empty());
  };

  // authenticatorSelection (0x0B) has no response parameters; it must clear
  // stale response bytes and ask for a physical confirmation.
  const util::Bytes request = requestWithCommand(0x0B, util::Bytes{0xA0});
  util::Bytes response = {0xDE, 0xAD};
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          ctap::dispatch(spanOf(request), response, authenticator)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  assertPrompted(1);

  // Windows BLE prefixes CTAP commands; 0x0B || A0 must dispatch as selection.
  const util::Bytes prefixed = {0x0B, 0xA0};
  response = {0xDE, 0xAD};
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          ctap::dispatch(spanOf(prefixed), response, authenticator)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  assertPrompted(2);

  ui.pushResult(ui::UiResult::Rejected);
  response = {0xDE, 0xAD};
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OPERATION_DENIED),
      static_cast<int>(
          ctap::dispatch(spanOf(prefixed), response, authenticator)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  assertPrompted(3);

  ui.pushResult(ui::UiResult::Timeout);
  response = {0xDE, 0xAD};
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::USER_ACTION_TIMEOUT),
      static_cast<int>(
          ctap::dispatch(spanOf(prefixed), response, authenticator)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  assertPrompted(4);
}

void test_dispatch_unknown_command(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const util::Bytes request = requestWithCommand(0x7F, util::Bytes{0xA0});
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_COMMAND),
      static_cast<int>(
          ctap::dispatch(spanOf(request), response, authenticator)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
}

void test_dispatch_invalid_cbor(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const util::Bytes garbage = {0x1C};  // Reserved CBOR additional info.
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_CBOR),
      static_cast<int>(
          ctap::dispatch(spanOf(garbage), response, authenticator)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());

  const util::Bytes truncated = {0xA2, 0x01, 0x04};
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_CBOR),
      static_cast<int>(
          ctap::dispatch(spanOf(truncated), response, authenticator)));
}

void test_dispatch_missing_parameter(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);

  // {2: {"id": "example.com"}} -- deliberately no clientDataHash (key 1).
  uint8_t buf[128];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(1));
  TEST_ASSERT_TRUE(writer.writeUint(0x02));
  TEST_ASSERT_TRUE(writer.beginMap(1));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("example.com")));
  const util::ByteSpan encoded = writer.result();
  const util::Bytes params(encoded.data, encoded.data + encoded.size);
  const util::Bytes request = requestWithCommand(0x01, params);

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::MISSING_PARAMETER),
      static_cast<int>(
          ctap::dispatch(spanOf(request), response, authenticator)));
  TEST_ASSERT_EQUAL_INT(
      0, authenticator.makeCredentialCalls);  // Rejected before invocation.
  TEST_ASSERT_EQUAL_size_t(0, response.size());
}

void test_dispatch_makecredential_requires_entity_ids(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  auto paramsWithMissingEntity = [](bool omitRpId, bool omitUserId) {
    const uint8_t hash[32] = {0};
    const uint8_t userId[1] = {0x42};
    uint8_t buf[256];
    cbor::Writer writer(buf, sizeof(buf));
    TEST_ASSERT_TRUE(writer.beginMap(4));
    TEST_ASSERT_TRUE(writer.writeUint(0x01));
    TEST_ASSERT_TRUE(writer.writeBytes(util::ByteSpan(hash, sizeof(hash))));
    TEST_ASSERT_TRUE(writer.writeUint(0x02));
    TEST_ASSERT_TRUE(writer.beginMap(1));
    if (omitRpId) {
      TEST_ASSERT_TRUE(writer.writeText(textSpan("name")));
      TEST_ASSERT_TRUE(writer.writeText(textSpan("Example")));
    } else {
      TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
      TEST_ASSERT_TRUE(writer.writeText(textSpan("example.com")));
    }
    TEST_ASSERT_TRUE(writer.writeUint(0x03));
    TEST_ASSERT_TRUE(writer.beginMap(1));
    if (omitUserId) {
      TEST_ASSERT_TRUE(writer.writeText(textSpan("name")));
      TEST_ASSERT_TRUE(writer.writeText(textSpan("alice")));
    } else {
      TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
      TEST_ASSERT_TRUE(
          writer.writeBytes(util::ByteSpan(userId, sizeof(userId))));
    }
    TEST_ASSERT_TRUE(writer.writeUint(0x04));
    TEST_ASSERT_TRUE(writer.beginArray(1));
    TEST_ASSERT_TRUE(writer.beginMap(1));
    TEST_ASSERT_TRUE(writer.writeText(textSpan("alg")));
    TEST_ASSERT_TRUE(writer.writeInt(-7));
    const util::ByteSpan encoded = writer.result();
    return util::Bytes(encoded.data, encoded.data + encoded.size);
  };

  // RP entity map without mandatory "id".
  const util::Bytes missingRpId = paramsWithMissingEntity(true, false);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::MISSING_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, missingRpId)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);

  // User entity map without mandatory "id".
  const util::Bytes missingUserId = paramsWithMissingEntity(false, true);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::MISSING_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, missingUserId)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);
}

namespace {

// Full makeCredential parameters with a caller-supplied, already-encoded
// pubKeyCredParams value for key 0x04.
util::Bytes makeCredentialParams(const util::Bytes& encodedAlgorithms) {
  const uint8_t hash32[32] = {0};
  const uint8_t userId[1] = {0x42};
  uint8_t buf[256];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(4));
  TEST_ASSERT_TRUE(writer.writeUint(0x01));
  TEST_ASSERT_TRUE(writer.writeBytes(util::ByteSpan(hash32, sizeof(hash32))));
  TEST_ASSERT_TRUE(writer.writeUint(0x02));
  TEST_ASSERT_TRUE(writer.beginMap(1));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("example.com")));
  TEST_ASSERT_TRUE(writer.writeUint(0x03));
  TEST_ASSERT_TRUE(writer.beginMap(1));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
  TEST_ASSERT_TRUE(writer.writeBytes(util::ByteSpan(userId, sizeof(userId))));
  TEST_ASSERT_TRUE(writer.writeUint(0x04));
  const util::ByteSpan prefix = writer.result();
  util::Bytes params(prefix.data, prefix.data + prefix.size);
  params.insert(params.end(), encodedAlgorithms.begin(),
                encodedAlgorithms.end());
  return params;
}

util::Bytes makeCredentialParamsWithUser(size_t userIdLength,
                                         size_t nameLength,
                                         size_t displayNameLength) {
  const uint8_t hash32[32] = {0};
  const util::Bytes userId(userIdLength, 0x42);
  const std::string name(nameLength, 'a');
  const std::string displayName(displayNameLength, 'A');
  const util::ByteSpan nameBytes(
      reinterpret_cast<const uint8_t*>(name.data()), name.size());
  const util::ByteSpan displayNameBytes(
      reinterpret_cast<const uint8_t*>(displayName.data()),
      displayName.size());

  uint8_t buf[1024];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(4));
  TEST_ASSERT_TRUE(writer.writeUint(0x01));
  TEST_ASSERT_TRUE(writer.writeBytes(util::ByteSpan(hash32, sizeof(hash32))));
  TEST_ASSERT_TRUE(writer.writeUint(0x02));
  TEST_ASSERT_TRUE(writer.beginMap(1));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("example.com")));
  TEST_ASSERT_TRUE(writer.writeUint(0x03));
  TEST_ASSERT_TRUE(writer.beginMap(3));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
  TEST_ASSERT_TRUE(writer.writeBytes(spanOf(userId)));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("name")));
  TEST_ASSERT_TRUE(writer.writeText(nameBytes));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("displayName")));
  TEST_ASSERT_TRUE(writer.writeText(displayNameBytes));
  TEST_ASSERT_TRUE(writer.writeUint(0x04));
  TEST_ASSERT_TRUE(writer.beginArray(1));
  TEST_ASSERT_TRUE(writer.beginMap(1));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("alg")));
  TEST_ASSERT_TRUE(writer.writeInt(-7));

  const util::ByteSpan encoded = writer.result();
  return util::Bytes(encoded.data, encoded.data + encoded.size);
}

util::Bytes getAssertionParamsWithAllowList(size_t count, size_t idLength) {
  const uint8_t hash32[32] = {0};
  const util::Bytes id(idLength, 0x11);

  uint8_t buf[2048];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(3));
  TEST_ASSERT_TRUE(writer.writeUint(0x01));
  TEST_ASSERT_TRUE(writer.writeText(textSpan("example.com")));
  TEST_ASSERT_TRUE(writer.writeUint(0x02));
  TEST_ASSERT_TRUE(writer.writeBytes(util::ByteSpan(hash32, sizeof(hash32))));
  TEST_ASSERT_TRUE(writer.writeUint(0x03));
  TEST_ASSERT_TRUE(writer.beginArray(count));
  for (size_t i = 0; i < count; ++i) {
    TEST_ASSERT_TRUE(writer.beginMap(1));
    TEST_ASSERT_TRUE(writer.writeText(textSpan("id")));
    TEST_ASSERT_TRUE(writer.writeBytes(spanOf(id)));
  }

  const util::ByteSpan encoded = writer.result();
  return util::Bytes(encoded.data, encoded.data + encoded.size);
}

// clientPIN parameters {2: 2 (getKeyAgreement), 3: <raw keyAgreement>}.
util::Bytes clientPinParams(const util::Bytes& encodedKeyAgreement) {
  uint8_t buf[64];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(2));
  TEST_ASSERT_TRUE(writer.writeUint(0x02));
  TEST_ASSERT_TRUE(writer.writeUint(2));
  TEST_ASSERT_TRUE(writer.writeUint(0x03));
  const util::ByteSpan prefix = writer.result();
  util::Bytes params(prefix.data, prefix.data + prefix.size);
  params.insert(params.end(), encodedKeyAgreement.begin(),
                encodedKeyAgreement.end());
  return params;
}

util::Bytes encodedFrom(const cbor::Writer& writer) {
  const util::ByteSpan encoded = writer.result();
  return util::Bytes(encoded.data, encoded.data + encoded.size);
}

}  // namespace

namespace {

const uint8_t kExpectedAaguid[16] = {
    0x6D, 0x35, 0x53, 0x54, 0x49, 0x43, 0x4B, 0x2D,
    0x46, 0x49, 0x44, 0x4F, 0x32, 0x42, 0x4C, 0x45};

ctap::MakeCredentialRequest baseMakeCredentialRequest() {
  ctap::MakeCredentialRequest request;
  request.clientDataHash.assign(32, 0x5A);
  request.rpId = "example.com";
  request.userId = util::Bytes{0x42};
  request.userName = "alice";
  request.userDisplayName = "Alice";
  request.algorithms.push_back(-7);
  request.up = true;
  return request;
}

class PinReadFailureBackend : public storage::MemoryStorageBackend {
 public:
  bool failPinRead = false;

  bool read(const char* key, util::Bytes& value) const override {
    if (failPinRead && key != nullptr && std::string(key) == "pin_hash") {
      return false;
    }
    return storage::MemoryStorageBackend::read(key, value);
  }
};

void test_pin_hash_read_failure_keeps_pin_enforcement(void) {
  crypto::FakeCrypto fake;
  PinReadFailureBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));
  backend.failPinRead = true;

  // A present but unreadable PIN hash must still count as a PIN. Otherwise
  // UV requests are silently downgraded to button-only operations.
  TEST_ASSERT_TRUE(store.pinSet());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(fake, store, ui);
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.uv = true;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_REQUIRED),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
}

void test_store_init_refuses_missing_secret_with_unreadable_pin(void) {
  crypto::FakeCrypto fake;
  PinReadFailureBackend backend;
  TEST_ASSERT_TRUE(backend.write("dev_secret",
                                 spanOf(patternedBytes(32, 14, 1))));
  TEST_ASSERT_TRUE(backend.write("pin_hash", spanOf(util::Bytes(29, 0x11))));
  TEST_ASSERT_TRUE(backend.erase("dev_secret"));
  backend.failPinRead = true;

  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_FALSE(store.init());
}

struct ParsedAttestation {
  std::string fmt;
  util::Bytes authData;
  int64_t alg = 0;
  util::Bytes sig;
  bool hasAlg = false;
  bool hasSig = false;
  bool hasX5c = false;
};

ParsedAttestation parseAttestation(const util::Bytes& response) {
  ParsedAttestation parsed;
  cbor::Reader reader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Map, type);
  TEST_ASSERT_TRUE(reader.enterMap(count));
  TEST_ASSERT_EQUAL_size_t(3, count);
  for (size_t i = 0; i < count; ++i) {
    uint64_t key = 0;
    TEST_ASSERT_TRUE(reader.next(type));
    TEST_ASSERT_TRUE(reader.readUint(key));
    switch (key) {
      case 0x01: {
        util::ByteSpan value;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Text, type);
        TEST_ASSERT_TRUE(reader.readText(value));
        parsed.fmt = textString(value);
        break;
      }
      case 0x02: {
        util::ByteSpan value;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Bytes, type);
        TEST_ASSERT_TRUE(reader.readBytes(value));
        parsed.authData.assign(value.data, value.data + value.size);
        break;
      }
      case 0x03: {
        size_t fields = 0;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Map, type);
        TEST_ASSERT_TRUE(reader.enterMap(fields));
        for (size_t j = 0; j < fields; ++j) {
          util::ByteSpan field;
          TEST_ASSERT_TRUE(reader.next(type));
          assertType(cbor::Type::Text, type);
          TEST_ASSERT_TRUE(reader.readText(field));
          const std::string name = textString(field);
          TEST_ASSERT_TRUE(reader.next(type));
          if (name == "alg") {
            TEST_ASSERT_TRUE(reader.readInt(parsed.alg));
            parsed.hasAlg = true;
          } else if (name == "sig") {
            util::ByteSpan value;
            TEST_ASSERT_TRUE(reader.readBytes(value));
            parsed.sig.assign(value.data, value.data + value.size);
            parsed.hasSig = true;
          } else {
            if (name == "x5c") {
              parsed.hasX5c = true;
            }
            TEST_ASSERT_TRUE(reader.skip());
          }
        }
        break;
      }
      default:
        TEST_ASSERT_TRUE(reader.skip());
        break;
    }
  }
  TEST_ASSERT_TRUE(reader.done());
  return parsed;
}

struct ParsedAuthData {
  util::Bytes rpIdHash;
  uint8_t flags = 0;
  uint32_t signCount = 0;
  util::Bytes aaguid;
  util::Bytes credentialId;
  util::Bytes coseKey;
};

ParsedAuthData parseAuthData(const util::Bytes& authData) {
  ParsedAuthData parsed;
  TEST_ASSERT_TRUE(authData.size() > 55);
  parsed.rpIdHash.assign(authData.begin(), authData.begin() + 32);
  parsed.flags = authData[32];
  parsed.signCount = (static_cast<uint32_t>(authData[33]) << 24) |
                     (static_cast<uint32_t>(authData[34]) << 16) |
                     (static_cast<uint32_t>(authData[35]) << 8) |
                     static_cast<uint32_t>(authData[36]);
  parsed.aaguid.assign(authData.begin() + 37, authData.begin() + 53);
  const size_t credIdLength =
      (static_cast<size_t>(authData[53]) << 8) | authData[54];
  TEST_ASSERT_TRUE(credIdLength > 0);
  TEST_ASSERT_TRUE(authData.size() >= 55 + credIdLength);
  parsed.credentialId.assign(authData.begin() + 55,
                             authData.begin() + 55 + credIdLength);
  parsed.coseKey.assign(authData.begin() + 55 + credIdLength, authData.end());
  return parsed;
}

void assertNoCredentials(storage::CredentialStore& store) {
  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(0, records.size());
}

ctap::GetAssertionRequest baseGetAssertionRequest() {
  ctap::GetAssertionRequest request;
  request.rpId = "example.com";
  request.clientDataHash.assign(32, 0x5A);
  request.up = true;
  return request;
}

void test_getassertion_record_read_failure_does_not_use_legacy_counter(void) {
  crypto::FakeCrypto crypto;
  RecordReadFailureBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes key = patternedBytes(32, 31, 1);
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
  TEST_ASSERT_TRUE(store.save(sampleCredential(key, id, "example.com", "alice")));

  backend.failCred0 = true;
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_TRUE(response.empty());
}

// Native-only fault injection: the first ECDSA attempt fails after the UI has
// already approved, exercising the authenticator's late failure path.
class FailOnceCrypto : public crypto::FakeCrypto {
 public:
  FailOnceCrypto() : failNextSign(true) {}

  bool ecdsaSignP256(util::ByteSpan priv, util::ByteSpan hash32,
                     util::Bytes& sigDer) override {
    if (failNextSign) {
      failNextSign = false;
      sigDer.clear();
      return false;
    }
    return crypto::FakeCrypto::ecdsaSignP256(priv, hash32, sigDer);
  }

 private:
  bool failNextSign;
};

class FailingSignCrypto : public crypto::FakeCrypto {
 public:
  bool ecdsaSignP256(util::ByteSpan, util::ByteSpan,
                     util::Bytes& sigDer) override {
    sigDer.clear();
    return false;
  }
};

// Probe the pending-assertion wipe used when the user picks one account.
class PendingAssertionProbe : public fido2::Authenticator {
 public:
  using fido2::Authenticator::Authenticator;

  void seedTwoKeys() {
    pendingAssertions_.resize(2);
    pendingAssertions_[0].privateKey.assign(32, 0x11);
    pendingAssertions_[1].privateKey.assign(32, 0x22);
  }

  void wipeFrom(size_t first) { wipePendingAssertionsFrom(first); }

  size_t pendingCount() const { return pendingAssertions_.size(); }

  const util::Bytes& keyAt(size_t index) const {
    return pendingAssertions_[index].privateKey;
  }
};

struct ParsedAssertion {
  util::Bytes credentialId;
  std::string credentialType;
  util::Bytes authData;
  util::Bytes signature;
  bool hasUser = false;
  util::Bytes userId;
  std::string userName;
  std::string userDisplayName;
  bool hasNumberOfCredentials = false;
  uint64_t numberOfCredentials = 0;
  bool hasUserSelected = false;
  bool userSelected = false;
};

ParsedAssertion parseAssertion(const util::Bytes& response) {
  ParsedAssertion parsed;
  cbor::Reader reader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Map, type);
  TEST_ASSERT_TRUE(reader.enterMap(count));
  TEST_ASSERT_TRUE(count >= 3);
  TEST_ASSERT_TRUE(count <= 6);
  for (size_t i = 0; i < count; ++i) {
    uint64_t key = 0;
    TEST_ASSERT_TRUE(reader.next(type));
    TEST_ASSERT_TRUE(reader.readUint(key));
    switch (key) {
      case 0x01: {  // credential descriptor
        size_t fields = 0;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Map, type);
        TEST_ASSERT_TRUE(reader.enterMap(fields));
        TEST_ASSERT_EQUAL_size_t(2, fields);
        for (size_t j = 0; j < fields; ++j) {
          util::ByteSpan field;
          TEST_ASSERT_TRUE(reader.next(type));
          assertType(cbor::Type::Text, type);
          TEST_ASSERT_TRUE(reader.readText(field));
          const std::string name = textString(field);
          TEST_ASSERT_TRUE(reader.next(type));
          if (name == "id") {
            util::ByteSpan value;
            TEST_ASSERT_TRUE(reader.readBytes(value));
            parsed.credentialId.assign(value.data, value.data + value.size);
          } else if (name == "type") {
            util::ByteSpan value;
            TEST_ASSERT_TRUE(reader.readText(value));
            parsed.credentialType = textString(value);
          } else {
            TEST_ASSERT_TRUE(reader.skip());
          }
        }
        break;
      }
      case 0x02: {  // authData
        util::ByteSpan value;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Bytes, type);
        TEST_ASSERT_TRUE(reader.readBytes(value));
        parsed.authData.assign(value.data, value.data + value.size);
        break;
      }
      case 0x03: {  // signature
        util::ByteSpan value;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Bytes, type);
        TEST_ASSERT_TRUE(reader.readBytes(value));
        parsed.signature.assign(value.data, value.data + value.size);
        break;
      }
      case 0x04: {  // user entity (discoverable credentials only)
        size_t fields = 0;
        parsed.hasUser = true;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Map, type);
        TEST_ASSERT_TRUE(reader.enterMap(fields));
        TEST_ASSERT_TRUE(fields >= 1);
        TEST_ASSERT_TRUE(fields <= 3);
        for (size_t j = 0; j < fields; ++j) {
          util::ByteSpan field;
          TEST_ASSERT_TRUE(reader.next(type));
          assertType(cbor::Type::Text, type);
          TEST_ASSERT_TRUE(reader.readText(field));
          const std::string name = textString(field);
          TEST_ASSERT_TRUE(reader.next(type));
          if (name == "id") {
            util::ByteSpan value;
            TEST_ASSERT_TRUE(reader.readBytes(value));
            parsed.userId.assign(value.data, value.data + value.size);
          } else if (name == "name") {
            util::ByteSpan value;
            TEST_ASSERT_TRUE(reader.readText(value));
            parsed.userName = textString(value);
          } else if (name == "displayName") {
            util::ByteSpan value;
            TEST_ASSERT_TRUE(reader.readText(value));
            parsed.userDisplayName = textString(value);
          } else {
            TEST_ASSERT_TRUE(reader.skip());
          }
        }
        break;
      }
      case 0x05: {  // numberOfCredentials
        parsed.hasNumberOfCredentials = true;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Uint, type);
        TEST_ASSERT_TRUE(reader.readUint(parsed.numberOfCredentials));
        break;
      }
      case 0x06: {  // userSelected
        parsed.hasUserSelected = true;
        TEST_ASSERT_TRUE(reader.next(type));
        assertType(cbor::Type::Bool, type);
        TEST_ASSERT_TRUE(reader.readBool(parsed.userSelected));
        break;
      }
      default:
        TEST_ASSERT_TRUE(reader.skip());
        break;
    }
  }
  TEST_ASSERT_TRUE(reader.done());
  return parsed;
}

struct ParsedAssertionAuthData {
  util::Bytes rpIdHash;
  uint8_t flags = 0;
  uint32_t signCount = 0;
};

ParsedAssertionAuthData parseAssertionAuthData(const util::Bytes& authData) {
  ParsedAssertionAuthData parsed;
  TEST_ASSERT_EQUAL_size_t(37, authData.size());  // No attested credential data.
  parsed.rpIdHash.assign(authData.begin(), authData.begin() + 32);
  parsed.flags = authData[32];
  parsed.signCount = (static_cast<uint32_t>(authData[33]) << 24) |
                     (static_cast<uint32_t>(authData[34]) << 16) |
                     (static_cast<uint32_t>(authData[35]) << 8) |
                     static_cast<uint32_t>(authData[36]);
  return parsed;
}

void assertAssertionSignature(crypto::Crypto& crypto, const util::Bytes& key,
                              const ctap::GetAssertionRequest& request,
                              const ParsedAssertion& assertion) {
  util::Bytes signedData = assertion.authData;
  signedData.insert(signedData.end(), request.clientDataHash.begin(),
                    request.clientDataHash.end());
  const util::Bytes hash = crypto.sha256(spanOf(signedData));
  util::Bytes expected;
  TEST_ASSERT_TRUE(crypto.ecdsaSignP256(spanOf(key), spanOf(hash), expected));
  assertSameBytes(expected, assertion.signature);
}

}  // namespace

void test_dispatch_rejects_malformed_algorithms(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  // {4: [{}]} -- descriptor without "alg".
  const util::Bytes withoutAlg = makeCredentialParams(util::Bytes{0x81, 0xA0});
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, withoutAlg)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);

  // {4: [{"alg": "ES256"}]} -- "alg" present but not an integer.
  uint8_t wrongTypeBuf[64];
  cbor::Writer wrongType(wrongTypeBuf, sizeof(wrongTypeBuf));
  TEST_ASSERT_TRUE(wrongType.beginArray(1));
  TEST_ASSERT_TRUE(wrongType.beginMap(1));
  TEST_ASSERT_TRUE(wrongType.writeText(textSpan("alg")));
  TEST_ASSERT_TRUE(wrongType.writeText(textSpan("ES256")));
  const util::Bytes withStringAlg =
      makeCredentialParams(encodedFrom(wrongType));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, withStringAlg)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);

  // {4: []} -- key present but empty.
  const util::Bytes emptyAlgorithms =
      makeCredentialParams(util::Bytes{0x80});
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, emptyAlgorithms)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);

  // {4: [{"alg": -7}]} -- still accepted and forwarded with alg == -7.
  uint8_t validBuf[64];
  cbor::Writer valid(validBuf, sizeof(validBuf));
  TEST_ASSERT_TRUE(valid.beginArray(1));
  TEST_ASSERT_TRUE(valid.beginMap(1));
  TEST_ASSERT_TRUE(valid.writeText(textSpan("alg")));
  TEST_ASSERT_TRUE(valid.writeInt(-7));
  const util::Bytes withEs256 = makeCredentialParams(encodedFrom(valid));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, withEs256)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(1, authenticator.makeCredentialCalls);
  TEST_ASSERT_EQUAL_size_t(1, authenticator.algorithms.size());
  TEST_ASSERT_EQUAL_INT64(-7, authenticator.algorithms[0]);
}

void test_dispatch_rejects_oversized_user_id(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  const util::Bytes params = makeCredentialParamsWithUser(65, 1, 1);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, params)), response, authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);
}

void test_dispatch_rejects_oversized_user_name(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  const util::Bytes params = makeCredentialParamsWithUser(1, 129, 1);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, params)), response, authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);
}

void test_dispatch_rejects_oversized_user_display_name(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  const util::Bytes params = makeCredentialParamsWithUser(1, 1, 129);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, params)), response, authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.makeCredentialCalls);
}

void test_dispatch_rejects_oversized_credential_list(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  const util::Bytes params = getAssertionParamsWithAllowList(9, 1);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x02, params)), response, authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.getAssertionCalls);
}

void test_dispatch_rejects_oversized_credential_id_in_list(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  const util::Bytes params = getAssertionParamsWithAllowList(1, 129);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x02, params)), response, authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.getAssertionCalls);
}

void test_dispatch_makecredential_windows_pin_key_order(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);

  uint8_t validBuf[64];
  cbor::Writer valid(validBuf, sizeof(validBuf));
  TEST_ASSERT_TRUE(valid.beginArray(1));
  TEST_ASSERT_TRUE(valid.beginMap(1));
  TEST_ASSERT_TRUE(valid.writeText(textSpan("alg")));
  TEST_ASSERT_TRUE(valid.writeInt(-7));

  // Windows encodes pinUvAuthParam under 0x08 and pinUvAuthProtocol under 0x09,
  // unlike the older 0x09/0x0A layout. An empty PIN auth must still parse.
  util::Bytes params = makeCredentialParams(encodedFrom(valid));
  params[0] = 0xA6;
  params.insert(params.end(), {0x08, 0x40, 0x09, 0x01});

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x01, params)), response, authenticator)));
  TEST_ASSERT_EQUAL_INT(1, authenticator.makeCredentialCalls);
  TEST_ASSERT_EQUAL_size_t(1, authenticator.algorithms.size());
  TEST_ASSERT_EQUAL_INT64(-7, authenticator.algorithms[0]);
}

void test_dispatch_rejects_deep_key_agreement(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  CountingAuthenticator authenticator(crypto, store, ui);
  util::Bytes response;

  // Five nested arrays exceed the four-level COSE_Key copy cap.
  uint8_t deepBuf[32];
  cbor::Writer deep(deepBuf, sizeof(deepBuf));
  for (size_t i = 0; i < 5; ++i) {
    TEST_ASSERT_TRUE(deep.beginArray(1));
  }
  TEST_ASSERT_TRUE(deep.writeUint(1));
  const util::Bytes tooDeep =
      clientPinParams(encodedFrom(deep));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_CBOR),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x06, tooDeep)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(0, authenticator.clientPinCalls);
  TEST_ASSERT_EQUAL_size_t(0, response.size());

  // A shallow COSE-like map stays within the cap and reaches the command.
  uint8_t shallowBuf[32];
  cbor::Writer shallow(shallowBuf, sizeof(shallowBuf));
  TEST_ASSERT_TRUE(shallow.beginMap(1));
  TEST_ASSERT_TRUE(shallow.writeUint(1));
  TEST_ASSERT_TRUE(shallow.writeUint(2));
  const util::Bytes normal =
      clientPinParams(encodedFrom(shallow));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(ctap::dispatch(
          spanOf(requestWithCommand(0x06, normal)), response,
          authenticator)));
  TEST_ASSERT_EQUAL_INT(1, authenticator.clientPinCalls);
}

void test_makecredential_resident(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.rk = true;
  request.uv = false;

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_TRUE(response.size() > 0);
  TEST_ASSERT_EQUAL_UINT8(0xA3, response[0]);  // CBOR map, no status byte.
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Registration),
                        static_cast<int>(ui.lastPrompt));
  TEST_ASSERT_EQUAL_STRING("example.com", ui.lastRpId.c_str());
  TEST_ASSERT_EQUAL_STRING("alice", ui.lastUser.c_str());
  TEST_ASSERT_EQUAL_INT(1, ui.calls);

  const ParsedAttestation att = parseAttestation(response);
  TEST_ASSERT_EQUAL_STRING("packed", att.fmt.c_str());
  TEST_ASSERT_TRUE(att.hasAlg);
  TEST_ASSERT_EQUAL_INT64(-7, att.alg);
  TEST_ASSERT_TRUE(att.hasSig);
  TEST_ASSERT_TRUE(att.sig.size() > 0);
  TEST_ASSERT_FALSE(att.hasX5c);

  const ParsedAuthData data = parseAuthData(att.authData);
  assertSameBytes(crypto.sha256(textSpan("example.com")), data.rpIdHash);
  TEST_ASSERT_TRUE((data.flags & 0x40) != 0);  // AT: attested credential data.
  TEST_ASSERT_TRUE((data.flags & 0x01) != 0);  // UP.
  // No PIN is set and no token was verified, so UV must stay clear.
  TEST_ASSERT_EQUAL_UINT8(0, data.flags & 0x04);
  TEST_ASSERT_EQUAL_UINT32(0, data.signCount);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(kExpectedAaguid, data.aaguid.data(), 16);
  TEST_ASSERT_EQUAL_size_t(14 + 32 + 8 + 16, data.credentialId.size());

  util::Bytes privateKey;
  TEST_ASSERT_TRUE(store.unwrapCredentialId(spanOf(data.credentialId),
                                            spanOf(data.rpIdHash), privateKey));
  TEST_ASSERT_EQUAL_size_t(32, privateKey.size());

  util::Bytes signedData = att.authData;
  signedData.insert(signedData.end(), request.clientDataHash.begin(),
                    request.clientDataHash.end());
  const util::Bytes hash = crypto.sha256(spanOf(signedData));
  util::Bytes expectedSig;
  TEST_ASSERT_TRUE(
      crypto.ecdsaSignP256(spanOf(privateKey), spanOf(hash), expectedSig));
  assertSameBytes(expectedSig, att.sig);

  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(1, records.size());
  TEST_ASSERT_TRUE(records[0].discoverable);
  assertSameBytes(data.credentialId, records[0].credentialId);
  assertSameBytes(privateKey, records[0].privateKey);
  TEST_ASSERT_EQUAL_STRING("alice", records[0].userName.c_str());
  TEST_ASSERT_EQUAL_STRING("Alice", records[0].userDisplayName.c_str());
  assertSameBytes(request.userId, records[0].userId);
}

void test_makecredential_unverified_param_without_pin_is_rejected(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  // A client asking for UV with an unverifiable param must be rejected before
  // any UI prompt instead of silently proceeding with UV clear.
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.uv = true;
  request.pinUvAuthParam = util::Bytes{0x01, 0x02, 0x03, 0x04};
  request.pinUvAuthProtocol = 1;

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_REQUIRED),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_INT(0, ui.calls);
  TEST_ASSERT_TRUE(response.empty());
}

void test_makecredential_uv_without_pin_is_rejected(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.uv = true;
  request.pinUvAuthProtocol = 1;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_REQUIRED),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_INT(0, ui.calls);
  TEST_ASSERT_TRUE(response.empty());

  request.uv = false;
  request.pinUvAuthProtocol = 99;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(authenticator.makeCredential(request, response)));
}

void test_makecredential_always_resident(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.rk = false;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, response)));

  const ParsedAttestation att = parseAttestation(response);
  const ParsedAuthData data = parseAuthData(att.authData);
  TEST_ASSERT_TRUE((data.flags & 0x40) != 0);  // AT is set even when rk=false.

  // Every credential is stored as discoverable even when the client did not
  // ask for rk: clients such as Windows omit allowList on some sites. The ID
  // still unwraps to the generated key.
  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(1, records.size());
  TEST_ASSERT_TRUE(records[0].discoverable);
  util::Bytes privateKey;
  TEST_ASSERT_TRUE(store.unwrapCredentialId(spanOf(data.credentialId),
                                            spanOf(data.rpIdHash), privateKey));
  TEST_ASSERT_EQUAL_size_t(32, privateKey.size());

  // authData carries a valid COSE_Key with the generated P-256 coordinates.
  util::Bytes generatedPriv;
  util::Bytes generatedPub;
  TEST_ASSERT_TRUE(crypto.p256KeyPair(generatedPriv, generatedPub));
  cbor::Reader cose(spanOf(data.coseKey));
  cbor::Type type = cbor::Type::Null;
  size_t fields = 0;
  TEST_ASSERT_TRUE(cose.next(type));
  assertType(cbor::Type::Map, type);
  TEST_ASSERT_TRUE(cose.enterMap(fields));
  TEST_ASSERT_EQUAL_size_t(5, fields);
  bool foundKty = false;
  bool foundAlg = false;
  bool foundCrv = false;
  bool foundX = false;
  bool foundY = false;
  int64_t value = 0;
  for (size_t i = 0; i < fields; ++i) {
    TEST_ASSERT_TRUE(cose.next(type));
    TEST_ASSERT_TRUE(cose.readInt(value));
    TEST_ASSERT_TRUE(cose.next(type));
    switch (value) {
      case 1:
        TEST_ASSERT_TRUE(cose.readInt(value));
        TEST_ASSERT_EQUAL_INT64(2, value);  // kty = EC2.
        foundKty = true;
        break;
      case 3:
        TEST_ASSERT_TRUE(cose.readInt(value));
        TEST_ASSERT_EQUAL_INT64(-7, value);  // alg = ES256.
        foundAlg = true;
        break;
      case -1:
        TEST_ASSERT_TRUE(cose.readInt(value));
        TEST_ASSERT_EQUAL_INT64(1, value);  // crv = P-256.
        foundCrv = true;
        break;
      case -2:
      case -3: {
        util::ByteSpan coordinate;
        TEST_ASSERT_TRUE(cose.readBytes(coordinate));
        TEST_ASSERT_EQUAL_size_t(32, coordinate.size);
        const size_t offset = value == -2 ? 1 : 33;
        TEST_ASSERT_EQUAL_UINT8_ARRAY(generatedPub.data() + offset,
                                      coordinate.data, 32);
        if (value == -2) {
          foundX = true;
        } else {
          foundY = true;
        }
        break;
      }
      default:
        TEST_ASSERT_TRUE(cose.skip());
        break;
    }
  }
  TEST_ASSERT_TRUE(cose.done());
  TEST_ASSERT_TRUE(foundKty && foundAlg && foundCrv && foundX && foundY);
}

void test_makecredential_exclude_list(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes otherHash = crypto.sha256(textSpan("other.example"));
  const util::Bytes key = patternedBytes(32, 5, 1);
  const util::Bytes sameRpId =
      store.makeCredentialId(spanOf(key), spanOf(rpHash));
  const util::Bytes otherRpId =
      store.makeCredentialId(spanOf(key), spanOf(otherHash));
  TEST_ASSERT_TRUE(sameRpId.size() > 0);
  TEST_ASSERT_TRUE(otherRpId.size() > 0);

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.excludeList.push_back(sameRpId);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::CREDENTIAL_EXCLUDED),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  TEST_ASSERT_EQUAL_INT(1, ui.calls);
  TEST_ASSERT_TRUE(ui.lastPrompt == ui::FakeUi::Prompt::Registration);
  assertNoCredentials(store);

  ui::FakeUi rejectedUi;
  rejectedUi.pushResult(ui::UiResult::Rejected);
  fido2::Authenticator rejectedAuthenticator(crypto, store, rejectedUi);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OPERATION_DENIED),
      static_cast<int>(rejectedAuthenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_INT(1, rejectedUi.calls);
  assertNoCredentials(store);

  // A valid ID minted for a different RP must not trigger exclusion.
  ui::FakeUi otherUi;
  fido2::Authenticator otherAuthenticator(crypto, store, otherUi);
  request.excludeList.clear();
  request.excludeList.push_back(otherRpId);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          otherAuthenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Registration),
                        static_cast<int>(otherUi.lastPrompt));

  // Malformed IDs are ignored rather than rejected outright.
  util::Bytes nextResponse;
  request.excludeList.clear();
  request.excludeList.push_back(util::Bytes{0xDE, 0xAD});
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          otherAuthenticator.makeCredential(request, nextResponse)));
  // Both successful registrations are now discoverable, even though the
  // request did not set rk.
  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(2, records.size());
}

void test_makecredential_key_copies_are_wiped(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes excludedKey = wipeTestKey(41);
  const util::Bytes excludedId =
      store.makeCredentialId(spanOf(excludedKey), spanOf(rpHash));
  TEST_ASSERT_TRUE(excludedId.size() > 0);

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::MakeCredentialRequest excludeRequest = baseMakeCredentialRequest();
  excludeRequest.excludeList.push_back(excludedId);
  util::Bytes response;
  beginWipeProbe(spanOf(excludedKey));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::CREDENTIAL_EXCLUDED),
      static_cast<int>(
          authenticator.makeCredential(excludeRequest, response)));
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());

  // FakeCrypto always generates the same deterministic private scalar.
  const util::Bytes generatedKey(32, 0x7B);
  response.clear();
  beginWipeProbe(spanOf(generatedKey));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          authenticator.makeCredential(baseMakeCredentialRequest(), response)));
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());
}

void test_makecredential_unsupported_alg(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.algorithms.clear();
  request.algorithms.push_back(-8);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::UNSUPPORTED_ALGORITHM),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  TEST_ASSERT_EQUAL_INT(0, ui.calls);
  assertNoCredentials(store);
}

void test_makecredential_rejected_by_user(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.rk = true;

  ui.pushResult(ui::UiResult::Rejected);
  util::Bytes response;
  const ctap::Status rejected =
      authenticator.makeCredential(request, response);
  // Assert the on-wire value, not the enum: comparing the enum to itself
  // would not catch a wrong status code assignment in Types.h.
  TEST_ASSERT_EQUAL_HEX8(0x27, ctap::statusCode(rejected));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Registration),
                        static_cast<int>(ui.lastPrompt));
  assertNoCredentials(store);

  // The 30 s confirmation limit surfaces as CTAP2_ERR_USER_ACTION_TIMEOUT.
  ui.pushResult(ui::UiResult::Timeout);
  util::Bytes timeoutResponse;
  const ctap::Status timedOut =
      authenticator.makeCredential(request, timeoutResponse);
  TEST_ASSERT_EQUAL_HEX8(0x2F, ctap::statusCode(timedOut));
  TEST_ASSERT_EQUAL_size_t(0, timeoutResponse.size());
  assertNoCredentials(store);
}

void test_makecredential_restores_idle_screen_after_approval(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_UINT(1, ui.idleCalls);
}

void test_getassertion_restores_idle_screen_after_confirmation(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 7, 1);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_UINT(1, ui.idleCalls);
}

void test_makecredential_rejection_restores_idle_screen(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ui.pushResult(ui::UiResult::Rejected);

  util::Bytes response;
  TEST_ASSERT_EQUAL_HEX8(
      0x27, ctap::statusCode(authenticator.makeCredential(
                baseMakeCredentialRequest(), response)));
  TEST_ASSERT_EQUAL_UINT(1, ui.idleCalls);
}

void test_getassertion_account_picker_restores_idle_only_once(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes keyA = patternedBytes(32, 8, 1);
  const util::Bytes keyB = patternedBytes(32, 8, 2);
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyA, store.makeCredentialId(spanOf(keyA), spanOf(rpHash)), "example.com",
      "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyB, store.makeCredentialId(spanOf(keyB), spanOf(rpHash)), "example.com",
      "bob")));

  ui::FakeUi ui;
  ui.selection = 1;
  fido2::Authenticator authenticator(crypto, store, ui);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          authenticator.getAssertion(baseGetAssertionRequest(), response)));
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Authentication),
                        static_cast<int>(ui.lastPrompt));
  TEST_ASSERT_EQUAL_UINT(1, ui.idleCalls);
}

void test_reset_restores_idle_screen_after_confirmation(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::OK),
                        static_cast<int>(authenticator.reset()));
  TEST_ASSERT_EQUAL_UINT(1, ui.idleCalls);
}

void test_dropped_account_keys_are_zeroized(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  PendingAssertionProbe authenticator(crypto, store, ui);
  authenticator.seedTwoKeys();
  uint8_t* dropped = const_cast<uint8_t*>(authenticator.keyAt(1).data());

  authenticator.wipeFrom(1);

  TEST_ASSERT_EQUAL_size_t(32, authenticator.keyAt(0).size());
  TEST_ASSERT_EQUAL_HEX8(0x11, authenticator.keyAt(0)[0]);
  TEST_ASSERT_TRUE(authenticator.keyAt(1).empty());
  for (size_t i = 0; i < 32; ++i) {
    TEST_ASSERT_EQUAL_HEX8(0, dropped[i]);
  }
}

void test_makecredential_sign_failure_does_not_save(void) {
  FailingSignCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(
          authenticator.makeCredential(baseMakeCredentialRequest(), response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  std::vector<storage::CredentialSummary> stored;
  TEST_ASSERT_TRUE(store.listCredentials(stored));
  TEST_ASSERT_EQUAL_size_t(0, stored.size());
}

void test_makecredential_store_full(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));

  for (uint32_t i = 0; i < storage::CredentialStore::kMaxCredentials; ++i) {
    const util::Bytes key = patternedBytes(32, i + 1, 9);
    const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
    TEST_ASSERT_TRUE(id.size() > 0);
    storage::CredentialRecord record;
    record.credentialId = id;
    record.privateKey = key;
    record.rpId = "example.com";
    record.userName = "user" + std::to_string(i);
    record.userDisplayName = "User";
    record.userId = util::Bytes{0x10};
    record.discoverable = true;
    TEST_ASSERT_TRUE(store.save(record));
  }

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.rk = true;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::KEY_STORE_FULL),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());

  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(storage::CredentialStore::kMaxCredentials,
                           records.size());
}

void test_makecredential_store_write_failure_is_not_full(void) {
  class RejectWritesBackend : public storage::MemoryStorageBackend {
   public:
    bool reject = false;
    bool write(const char* key, util::ByteSpan value) override {
      if (reject && key != nullptr && std::string(key).find("cred_") == 0) {
        return false;
      }
      return storage::MemoryStorageBackend::write(key, value);
    }
  };
  RejectWritesBackend backend;
  crypto::FakeCrypto crypto;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  for (uint32_t i = 0; i < storage::CredentialStore::kMaxCredentials - 1; ++i) {
    const util::Bytes key = patternedBytes(32, i + 100, 1);
    const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
    storage::CredentialRecord record;
    record.credentialId = id;
    record.privateKey = key;
    record.rpId = "example.com";
    record.userName = "user" + std::to_string(i);
    record.userDisplayName = "User";
    record.userId = util::Bytes{0x10};
    record.discoverable = true;
    TEST_ASSERT_TRUE(store.save(record));
  }
  backend.reject = true;
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.rk = true;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(authenticator.makeCredential(request, response)));
}

void test_getassertion_key_copies_are_wiped(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));

  // Self-contained allowList credential: candidate copies the unwrapped key.
  const util::Bytes nonResidentKey = wipeTestKey(31);
  const util::Bytes nonResidentId =
      store.makeCredentialId(spanOf(nonResidentKey), spanOf(rpHash));
  TEST_ASSERT_TRUE(nonResidentId.size() > 0);
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(nonResidentId);
  util::Bytes response;
  beginWipeProbe(spanOf(nonResidentKey));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());
  authenticator.cancel();

  // Resident allowList credential: record and candidate both copy the key.
  const util::Bytes residentKey = wipeTestKey(32);
  const util::Bytes residentId =
      store.makeCredentialId(spanOf(residentKey), spanOf(rpHash));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(residentKey, residentId, "example.com",
                                  "alice")));
  ctap::GetAssertionRequest residentAllow = baseGetAssertionRequest();
  residentAllow.allowList.push_back(residentId);
  response.clear();
  beginWipeProbe(spanOf(residentKey));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(residentAllow, response)));
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());
  authenticator.cancel();

  // Resident lookup without allowList: the records vector and candidate copies
  // must not outlive the call unwiped.
  const util::Bytes rpKey = wipeTestKey(33);
  const util::Bytes rpId = store.makeCredentialId(spanOf(rpKey), spanOf(rpHash));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(rpKey, rpId, "example.com", "bob")));
  ctap::GetAssertionRequest residentRequest = baseGetAssertionRequest();
  residentRequest.rk = true;
  response.clear();
  beginWipeProbe(spanOf(rpKey));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(residentRequest, response)));
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());
  authenticator.cancel();
}

void test_getassertion_by_allow_list(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 5, 1);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
  TEST_ASSERT_TRUE(id.size() > 0);

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_UINT8(0xA3, response[0]);  // 3-entry CBOR map, no status.
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Authentication),
                        static_cast<int>(ui.lastPrompt));
  TEST_ASSERT_EQUAL_STRING("example.com", ui.lastRpId.c_str());
  TEST_ASSERT_EQUAL_INT(1, ui.calls);

  const ParsedAssertion assertion = parseAssertion(response);
  TEST_ASSERT_EQUAL_STRING("public-key", assertion.credentialType.c_str());
  assertSameBytes(id, assertion.credentialId);
  TEST_ASSERT_FALSE(assertion.hasUser);  // Non-resident: no user entity.
  TEST_ASSERT_FALSE(assertion.hasNumberOfCredentials);
  TEST_ASSERT_FALSE(assertion.hasUserSelected);
  TEST_ASSERT_TRUE(assertion.signature.size() > 0);

  const ParsedAssertionAuthData data =
      parseAssertionAuthData(assertion.authData);
  assertSameBytes(rpHash, data.rpIdHash);
  TEST_ASSERT_TRUE((data.flags & 0x01) != 0);  // UP after UI approval.
  TEST_ASSERT_EQUAL_UINT8(0, data.flags & 0x04);  // UV stays clear (Task 9).
  TEST_ASSERT_EQUAL_UINT8(0, data.flags & 0x40);  // No attested credential data.
  TEST_ASSERT_EQUAL_UINT32(1, data.signCount);
  assertAssertionSignature(crypto, key, request, assertion);
  assertNoCredentials(store);

  // Denial and timeout surface as CTAP errors; neither emits an assertion nor
  // consumes a sign counter.
  ui.pushResult(ui::UiResult::Rejected);
  util::Bytes denied;
  const ctap::Status rejected = authenticator.getAssertion(request, denied);
  TEST_ASSERT_EQUAL_HEX8(0x27, ctap::statusCode(rejected));
  TEST_ASSERT_EQUAL_size_t(0, denied.size());

  ui.pushResult(ui::UiResult::Timeout);
  util::Bytes timedOut;
  const ctap::Status timeout = authenticator.getAssertion(request, timedOut);
  TEST_ASSERT_EQUAL_HEX8(0x2F, ctap::statusCode(timeout));
  TEST_ASSERT_EQUAL_size_t(0, timedOut.size());

  util::Bytes next;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, next)));
  const ParsedAssertion nextAssertion = parseAssertion(next);
  TEST_ASSERT_EQUAL_UINT32(
      2, parseAssertionAuthData(nextAssertion.authData).signCount);
}

void test_getassertion_up_false_is_silent_probe(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 5, 2);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);
  request.up = false;

  // Chrome's silent credential probe: sign, but never show a screen and do
  // not claim user presence.
  util::Bytes probe;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, probe)));
  TEST_ASSERT_EQUAL_INT(0, ui.calls);
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::None),
                        static_cast<int>(ui.lastPrompt));
  const ParsedAssertion probeParsed = parseAssertion(probe);
  const ParsedAssertionAuthData probeData =
      parseAssertionAuthData(probeParsed.authData);
  TEST_ASSERT_EQUAL_UINT8(0, probeData.flags & 0x01);  // UP stays clear.
  TEST_ASSERT_EQUAL_UINT32(1, probeData.signCount);
  uint32_t storedCount = 0;
  TEST_ASSERT_TRUE(store.loadLegacySignCount(spanOf(id), storedCount));
  TEST_ASSERT_EQUAL_UINT32(0, storedCount);

  // The real request repeats the same challenge with up=true; exactly one
  // prompt is shown and the response carries user presence.
  request.up = true;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_INT(1, ui.calls);
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Authentication),
                        static_cast<int>(ui.lastPrompt));
  const ParsedAssertion assertion = parseAssertion(response);
  const ParsedAssertionAuthData data =
      parseAssertionAuthData(assertion.authData);
  TEST_ASSERT_TRUE((data.flags & 0x01) != 0);
  TEST_ASSERT_EQUAL_UINT32(1, data.signCount);
  TEST_ASSERT_TRUE(store.loadLegacySignCount(spanOf(id), storedCount));
  TEST_ASSERT_EQUAL_UINT32(1, storedCount);
  assertAssertionSignature(crypto, key, request, assertion);
}

void test_getassertion_up_false_preserves_stored_sign_count(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 5, 2);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
  TEST_ASSERT_TRUE(store.save(sampleCredential(key, id, "example.com", "alice")));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);
  request.up = false;

  util::Bytes probe;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, probe)));
  const ParsedAssertion probeAssertion = parseAssertion(probe);
  TEST_ASSERT_TRUE(probeAssertion.userName.empty());
  TEST_ASSERT_TRUE(probeAssertion.userDisplayName.empty());
  TEST_ASSERT_EQUAL_UINT32(
      8, parseAssertionAuthData(probeAssertion.authData).signCount);
  storage::CredentialRecord stored;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(id), stored));
  TEST_ASSERT_EQUAL_UINT32(7, stored.signCount);

  request.up = true;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_UINT32(
      8, parseAssertionAuthData(parseAssertion(response).authData).signCount);
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(id), stored));
  TEST_ASSERT_EQUAL_UINT32(8, stored.signCount);
}

void test_getassertion_up_false_skips_account_picker(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes keyA = patternedBytes(32, 5, 3);
  const util::Bytes keyB = patternedBytes(32, 5, 4);
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyA, store.makeCredentialId(spanOf(keyA), spanOf(rpHash)),
      "example.com", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyB, store.makeCredentialId(spanOf(keyB), spanOf(rpHash)),
      "example.com", "bob")));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.up = false;

  // A silent probe must not open the account picker either.
  util::Bytes probe;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, probe)));
  TEST_ASSERT_EQUAL_INT(0, ui.calls);
  const ParsedAssertion assertion = parseAssertion(probe);
  TEST_ASSERT_FALSE(assertion.hasNumberOfCredentials);
  TEST_ASSERT_EQUAL_UINT8(0,
                          parseAssertionAuthData(assertion.authData).flags &
                              0x01);
}

void test_getassertion_rp_id_mismatch(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes key = patternedBytes(32, 4, 2);
  const util::Bytes otherHash = crypto.sha256(textSpan("other.example"));
  const util::Bytes foreignId =
      store.makeCredentialId(spanOf(key), spanOf(otherHash));
  TEST_ASSERT_TRUE(foreignId.size() > 0);

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(foreignId);
  util::Bytes response;
  const ctap::Status mismatch = authenticator.getAssertion(request, response);
  TEST_ASSERT_EQUAL_HEX8(0x22, ctap::statusCode(mismatch));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  TEST_ASSERT_EQUAL_INT(0, ui.calls);  // No prompt for unusable credentials.

  // A malformed ID is ignored the same way.
  request.allowList.clear();
  request.allowList.push_back(util::Bytes{0xDE, 0xAD});
  const ctap::Status malformed = authenticator.getAssertion(request, response);
  TEST_ASSERT_EQUAL_HEX8(0x22, ctap::statusCode(malformed));
  TEST_ASSERT_EQUAL_size_t(0, response.size());

  // Neither one hides a valid ID later in the allowList.
  const util::Bytes ownHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes ownId = store.makeCredentialId(spanOf(key), spanOf(ownHash));
  request.allowList.push_back(ownId);
  util::Bytes accepted;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, accepted)));
  assertSameBytes(ownId, parseAssertion(accepted).credentialId);
}

void test_getassertion_resident_by_rp(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 3, 7);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
  TEST_ASSERT_TRUE(store.save(sampleCredential(key, id, "example.com", "alice")));

  // findByRpId() does not filter on discoverable: getAssertion must.
  const util::Bytes hiddenKey = patternedBytes(32, 3, 8);
  const util::Bytes hiddenId =
      store.makeCredentialId(spanOf(hiddenKey), spanOf(rpHash));
  storage::CredentialRecord hidden =
      sampleCredential(hiddenKey, hiddenId, "example.com", "hidden");
  hidden.discoverable = false;
  TEST_ASSERT_TRUE(store.save(hidden));

  // A resident credential of another RP is not a candidate either.
  const util::Bytes otherHash = crypto.sha256(textSpan("other.example"));
  const util::Bytes otherKey = patternedBytes(32, 3, 9);
  const util::Bytes otherId =
      store.makeCredentialId(spanOf(otherKey), spanOf(otherHash));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(otherKey, otherId, "other.example", "carol")));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.rk = true;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Authentication),
                        static_cast<int>(ui.lastPrompt));
  TEST_ASSERT_EQUAL_STRING("example.com", ui.lastRpId.c_str());
  TEST_ASSERT_EQUAL_STRING("alice", ui.lastUser.c_str());

  const ParsedAssertion assertion = parseAssertion(response);
  TEST_ASSERT_FALSE(assertion.hasNumberOfCredentials);
  TEST_ASSERT_TRUE(assertion.hasUser);
  TEST_ASSERT_TRUE(assertion.userName.empty());
  TEST_ASSERT_TRUE(assertion.userDisplayName.empty());
  assertSameBytes(util::Bytes{0x10, 0x20, 0x30}, assertion.userId);

  const ParsedAssertionAuthData data =
      parseAssertionAuthData(assertion.authData);
  assertSameBytes(rpHash, data.rpIdHash);
  TEST_ASSERT_TRUE((data.flags & 0x01) != 0);
  TEST_ASSERT_EQUAL_UINT32(8, data.signCount);  // Stored record started at 7.
  assertAssertionSignature(crypto, key, request, assertion);

  storage::CredentialRecord updated;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(id), updated));
  TEST_ASSERT_EQUAL_UINT32(8, updated.signCount);
}

void test_getassertion_multiple_accounts(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes keyA = patternedBytes(32, 2, 1);
  const util::Bytes keyB = patternedBytes(32, 2, 2);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA), spanOf(rpHash));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB), spanOf(rpHash));
  storage::CredentialRecord alice = sampleCredential(keyA, idA, "example.com", "alice");
  storage::CredentialRecord bob = sampleCredential(keyB, idB, "example.com", "bob");
  alice.signCount = 7;
  bob.signCount = 3;
  TEST_ASSERT_TRUE(store.save(alice));
  TEST_ASSERT_TRUE(store.save(bob));

  ui::FakeUi ui;
  ui.selection = 0;
  fido2::Authenticator authenticator(crypto, store, ui);
  const ctap::GetAssertionRequest request = baseGetAssertionRequest();

  util::Bytes first;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, first)));
  TEST_ASSERT_EQUAL_size_t(2, ui.shownNames.size());
  TEST_ASSERT_EQUAL_STRING("alice Display", ui.shownNames[0].c_str());
  TEST_ASSERT_EQUAL_STRING("bob Display", ui.shownNames[1].c_str());
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Authentication),
                        static_cast<int>(ui.lastPrompt));
  TEST_ASSERT_EQUAL_INT(2, ui.calls);  // picker + one approval
  const ParsedAssertion parsedFirst = parseAssertion(first);
  TEST_ASSERT_FALSE(parsedFirst.hasNumberOfCredentials);
  TEST_ASSERT_TRUE(parsedFirst.hasUserSelected);
  assertSameBytes(idA, parsedFirst.credentialId);
  TEST_ASSERT_TRUE(parsedFirst.userName.empty());
  TEST_ASSERT_TRUE(parsedFirst.userDisplayName.empty());
  TEST_ASSERT_EQUAL_UINT32(
      8, parseAssertionAuthData(parsedFirst.authData).signCount);
  assertAssertionSignature(crypto, keyA, request, parsedFirst);
  util::Bytes noNext;
  TEST_ASSERT_EQUAL_HEX8(0x30,
                         ctap::statusCode(authenticator.getNextAssertion(noNext)));
  TEST_ASSERT_EQUAL_size_t(0, noNext.size());
}

void test_getassertion_picker_timeout_aborts(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes keyA = patternedBytes(32, 2, 11);
  const util::Bytes keyB = patternedBytes(32, 2, 12);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA), spanOf(rpHash));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB), spanOf(rpHash));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyA, idA, "example.com", "alice")));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyB, idB, "example.com", "bob")));
  const ctap::GetAssertionRequest request = baseGetAssertionRequest();

  ui::FakeUi ui;
  ui.selection = ui::M5Ui::kAccountTimeout;
  fido2::Authenticator authenticator(crypto, store, ui);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::USER_ACTION_TIMEOUT),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  TEST_ASSERT_EQUAL_INT(1, ui.calls);  // picker only; no approval screen
  util::Bytes next;
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::NOT_ALLOWED),
                        static_cast<int>(authenticator.getNextAssertion(next)));
  TEST_ASSERT_EQUAL_size_t(0, next.size());

  ui::FakeUi unknownUi;
  unknownUi.selection = -99;
  fido2::Authenticator unknown(crypto, store, unknownUi);
  util::Bytes unknownResponse;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OPERATION_DENIED),
      static_cast<int>(unknown.getAssertion(request, unknownResponse)));
  TEST_ASSERT_EQUAL_size_t(0, unknownResponse.size());
  TEST_ASSERT_EQUAL_INT(1, unknownUi.calls);

  ui::FakeUi outOfRangeUi;
  outOfRangeUi.selection = 99;
  fido2::Authenticator outOfRange(crypto, store, outOfRangeUi);
  util::Bytes outOfRangeResponse;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OPERATION_DENIED),
      static_cast<int>(
          outOfRange.getAssertion(request, outOfRangeResponse)));
  TEST_ASSERT_EQUAL_size_t(0, outOfRangeResponse.size());
  TEST_ASSERT_EQUAL_INT(1, outOfRangeUi.calls);
  util::Bytes outOfRangeNext;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(outOfRange.getNextAssertion(outOfRangeNext)));
  TEST_ASSERT_EQUAL_size_t(0, outOfRangeNext.size());
}

void test_account_picker_labels_distinguish_same_name(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes keyA = patternedBytes(32, 2, 21);
  const util::Bytes keyB = patternedBytes(32, 2, 22);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA), spanOf(rpHash));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB), spanOf(rpHash));
  storage::CredentialRecord alice =
      sampleCredential(keyA, idA, "example.com", "alice");
  storage::CredentialRecord bob =
      sampleCredential(keyB, idB, "example.com", "alice");
  alice.userDisplayName = "Alice";
  bob.userDisplayName = "Alice";
  alice.userId = util::Bytes{0x12, 0x34};
  bob.userId = util::Bytes{0xAB, 0xCD};
  TEST_ASSERT_TRUE(store.save(alice));
  TEST_ASSERT_TRUE(store.save(bob));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const ctap::GetAssertionRequest request = baseGetAssertionRequest();
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::OK),
                        static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_size_t(2, ui.shownNames.size());
  TEST_ASSERT_TRUE(ui.shownNames[0] != ui.shownNames[1]);
  TEST_ASSERT_EQUAL_INT(0, ui.shownNames[0].compare(0, 7, "Alice #"));
  TEST_ASSERT_EQUAL_INT(0, ui.shownNames[1].compare(0, 7, "Alice #"));
  TEST_ASSERT_EQUAL_size_t(11, ui.shownNames[0].size());
  TEST_ASSERT_EQUAL_size_t(11, ui.shownNames[1].size());
  TEST_ASSERT_TRUE(ui.shownNames[0].substr(7) != ui.shownNames[1].substr(7));
}

void test_getassertion_no_credentials(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  util::Bytes response;
  const ctap::Status empty = authenticator.getAssertion(request, response);
  TEST_ASSERT_EQUAL_HEX8(0x2E, ctap::statusCode(empty));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  TEST_ASSERT_EQUAL_INT(0, ui.calls);
  TEST_ASSERT_EQUAL_HEX8(
      0x30, ctap::statusCode(authenticator.getNextAssertion(response)));

  // A clientDataHash of the wrong size is rejected before any lookup.
  request.clientDataHash.resize(31);
  const ctap::Status badHash = authenticator.getAssertion(request, response);
  TEST_ASSERT_EQUAL_HEX8(0x02, ctap::statusCode(badHash));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
}

void test_getassertion_sign_count_increments(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 9, 4);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);

  util::Bytes first;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, first)));
  const ParsedAssertion parsedFirst = parseAssertion(first);
  TEST_ASSERT_EQUAL_UINT32(
      1, parseAssertionAuthData(parsedFirst.authData).signCount);
  assertAssertionSignature(crypto, key, request, parsedFirst);

  util::Bytes second;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, second)));
  const ParsedAssertion parsedSecond = parseAssertion(second);
  TEST_ASSERT_EQUAL_UINT32(
      2, parseAssertionAuthData(parsedSecond.authData).signCount);
  assertAssertionSignature(crypto, key, request, parsedSecond);
  TEST_ASSERT_FALSE(parsedFirst.signature == parsedSecond.signature);

  uint32_t storedCount = 0;
  TEST_ASSERT_TRUE(store.loadLegacySignCount(spanOf(id), storedCount));
  TEST_ASSERT_EQUAL_UINT32(2, storedCount);

  // A new Authenticator sees the same NVS: a device restart must not reuse 1.
  fido2::Authenticator rebooted(crypto, store, ui);
  rebooted.cancel();
  util::Bytes third;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(rebooted.getAssertion(request, third)));
  TEST_ASSERT_EQUAL_UINT32(
      3, parseAssertionAuthData(parseAssertion(third).authData).signCount);
}

class LegacyCounterWriteFailureBackend : public storage::MemoryStorageBackend {
 public:
  bool write(const char* key, util::ByteSpan value) override {
    if (key != nullptr && key[0] == 'n') {
      return false;
    }
    return storage::MemoryStorageBackend::write(key, value);
  }
};

void test_getassertion_legacy_counter_write_failure_denies(void) {
  crypto::FakeCrypto crypto;
  LegacyCounterWriteFailureBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 9, 4);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);
  util::Bytes response = {0xDE, 0xAD};

  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_TRUE(response.empty());
}

class CorruptSecondLegacyCounterBackend : public storage::MemoryStorageBackend {
 public:
  bool exists(const char* key) const override {
    if (key != nullptr && key[0] == 'n' && ++counterChecks == 2) {
      return true;  // The corrupt key is present, just unreadable as u32.
    }
    return storage::MemoryStorageBackend::exists(key);
  }

  bool read(const char* key, util::Bytes& value) const override {
    if (key != nullptr && key[0] == 'n' && ++counterReads == 2) {
      value.assign(3, 0);  // Valid presence, invalid u32 payload.
      return true;
    }
    return storage::MemoryStorageBackend::read(key, value);
  }

 private:
  mutable int counterChecks = 0;
  mutable int counterReads = 0;
};

void test_getassertion_failed_legacy_counter_load_drops_pending(void) {
  crypto::FakeCrypto crypto;
  CorruptSecondLegacyCounterBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes firstKey = patternedBytes(32, 9, 4);
  const util::Bytes secondKey = patternedBytes(32, 7, 5);
  const util::Bytes firstId =
      store.makeCredentialId(spanOf(firstKey), spanOf(rpHash));
  const util::Bytes secondId =
      store.makeCredentialId(spanOf(secondKey), spanOf(rpHash));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(firstId);
  request.allowList.push_back(secondId);
  util::Bytes response = {0xDE, 0xAD};

  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_TRUE(response.empty());
  TEST_ASSERT_EQUAL_INT(0, ui.calls);

  util::Bytes next;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(authenticator.getNextAssertion(next)));
  TEST_ASSERT_TRUE(next.empty());
  TEST_ASSERT_EQUAL_INT(0, ui.calls);
}

void test_getassertion_failed_legacy_counter_read_denies(void) {
  crypto::FakeCrypto crypto;
  MissingKeyReadFailureBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 9, 6);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);
  util::Bytes first;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, first)));

  authenticator.cancel();
  backend.failCounter = true;
  util::Bytes second;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(authenticator.getAssertion(request, second)));
  TEST_ASSERT_TRUE(second.empty());
}

void test_getassertion_failure_preserves_counter_and_pending(void) {
  FailOnceCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 9, 5);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));

  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);

  // A late signing failure after UI approval must consume nothing and emit
  // nothing.
  util::Bytes failed;
  TEST_ASSERT_EQUAL_HEX8(
      0x02, ctap::statusCode(authenticator.getAssertion(request, failed)));
  TEST_ASSERT_EQUAL_size_t(0, failed.size());

  // No stale candidate can be issued by a following getNextAssertion.
  util::Bytes stale;
  TEST_ASSERT_EQUAL_HEX8(
      0x30, ctap::statusCode(authenticator.getNextAssertion(stale)));
  TEST_ASSERT_EQUAL_size_t(0, stale.size());

  // The volatile counter survived: the next assertion still uses signCount 1.
  util::Bytes recovered;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, recovered)));
  const ParsedAssertion assertion = parseAssertion(recovered);
  TEST_ASSERT_EQUAL_UINT32(
      1, parseAssertionAuthData(assertion.authData).signCount);
  assertAssertionSignature(crypto, key, request, assertion);

  // The same must hold for a resident credential: no NVS write on failure.
  const util::Bytes residentKey = patternedBytes(32, 9, 6);
  const util::Bytes residentId =
      store.makeCredentialId(spanOf(residentKey), spanOf(rpHash));
  TEST_ASSERT_TRUE(store.save(
      sampleCredential(residentKey, residentId, "example.com", "resident")));
  FailOnceCrypto residentCrypto;
  ui::FakeUi residentUi;
  fido2::Authenticator residentAuth(residentCrypto, store, residentUi);
  const ctap::GetAssertionRequest residentRequest = baseGetAssertionRequest();
  util::Bytes residentFailed;
  TEST_ASSERT_EQUAL_HEX8(
      0x02, ctap::statusCode(
                residentAuth.getAssertion(residentRequest, residentFailed)));
  TEST_ASSERT_EQUAL_size_t(0, residentFailed.size());
  TEST_ASSERT_EQUAL_HEX8(
      0x30, ctap::statusCode(residentAuth.getNextAssertion(stale)));
  storage::CredentialRecord unchanged;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(residentId), unchanged));
  TEST_ASSERT_EQUAL_UINT32(7, unchanged.signCount);

  util::Bytes residentOk;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          residentAuth.getAssertion(residentRequest, residentOk)));
  TEST_ASSERT_EQUAL_UINT32(
      8, parseAssertionAuthData(parseAssertion(residentOk).authData).signCount);
}

void test_getassertion_user_selected_reflects_selection(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes keyA = patternedBytes(32, 2, 3);
  const util::Bytes keyB = patternedBytes(32, 2, 4);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA), spanOf(rpHash));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB), spanOf(rpHash));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyA, idA, "example.com", "alice")));
  TEST_ASSERT_TRUE(
      store.save(sampleCredential(keyB, idB, "example.com", "bob")));
  const ctap::GetAssertionRequest request = baseGetAssertionRequest();

  // A picker timeout ends the command at the picker: no approval, no assertion.
  ui::FakeUi noChoiceUi;
  noChoiceUi.selection = ui::M5Ui::kAccountTimeout;
  fido2::Authenticator noChoice(crypto, store, noChoiceUi);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::USER_ACTION_TIMEOUT),
      static_cast<int>(noChoice.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
  TEST_ASSERT_EQUAL_INT(1, noChoiceUi.calls);

  // A non-negative in-range result (including 0) is a real selection.
  ui::FakeUi selectedUi;
  selectedUi.selection = 0;
  fido2::Authenticator selected(crypto, store, selectedUi);
  util::Bytes selectedResponse;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(selected.getAssertion(request, selectedResponse)));
  const ParsedAssertion selectedParsed = parseAssertion(selectedResponse);
  TEST_ASSERT_FALSE(selectedParsed.hasNumberOfCredentials);
  TEST_ASSERT_TRUE(selectedParsed.hasUserSelected);
  TEST_ASSERT_TRUE(selectedParsed.userSelected);
}

namespace {

// Test-side implementation of the CTAP PIN/UV protocol 1 platform role. The
// native Crypto fake is deterministic, so the "platform" and "authenticator"
// key pairs agree and every shared secret is reproducible.
bool readCosePublic(cbor::Reader& reader, util::Bytes& pub) {
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  if (!reader.next(type) || type != cbor::Type::Map ||
      !reader.enterMap(count)) {
    return false;
  }
  util::Bytes x;
  util::Bytes y;
  for (size_t i = 0; i < count; ++i) {
    if (!reader.next(type)) {
      return false;
    }
    int64_t key = 0;
    if (type == cbor::Type::Uint) {
      uint64_t raw = 0;
      if (!reader.readUint(raw) || raw > 0x7FFFFFFFFFFFFFFFULL) {
        return false;
      }
      key = static_cast<int64_t>(raw);
    } else if (type == cbor::Type::Nint) {
      if (!reader.readInt(key)) {
        return false;
      }
    } else {
      return false;
    }
    util::ByteSpan value;
    if (key == -2 || key == -3) {
      if (!reader.readBytes(value) || value.size != 32) {
        return false;
      }
      if (key == -2) {
        x.assign(value.data, value.data + value.size);
      } else {
        y.assign(value.data, value.data + value.size);
      }
    } else if (!reader.skip()) {
      return false;
    }
  }
  if (x.size() != 32 || y.size() != 32 || !reader.done()) {
    return false;
  }
  pub.clear();
  pub.push_back(0x04);
  pub.insert(pub.end(), x.begin(), x.end());
  pub.insert(pub.end(), y.begin(), y.end());
  return true;
}

util::Bytes encodeCosePublic(const util::Bytes& publicKey) {
  TEST_ASSERT_EQUAL_size_t(65, publicKey.size());
  TEST_ASSERT_EQUAL_UINT8(0x04, publicKey[0]);
  uint8_t buf[128];
  cbor::Writer writer(buf, sizeof(buf));
  TEST_ASSERT_TRUE(writer.beginMap(5));
  TEST_ASSERT_TRUE(writer.writeUint(1));
  TEST_ASSERT_TRUE(writer.writeUint(2));  // kty: EC2
  TEST_ASSERT_TRUE(writer.writeUint(3));
  TEST_ASSERT_TRUE(writer.writeInt(-25));  // alg: ECDH-ES+HKDF-256
  TEST_ASSERT_TRUE(writer.writeInt(-1));
  TEST_ASSERT_TRUE(writer.writeUint(1));  // crv: P-256
  TEST_ASSERT_TRUE(writer.writeInt(-2));
  TEST_ASSERT_TRUE(writer.writeBytes(
      util::ByteSpan(publicKey.data() + 1, 32)));
  TEST_ASSERT_TRUE(writer.writeInt(-3));
  TEST_ASSERT_TRUE(writer.writeBytes(
      util::ByteSpan(publicKey.data() + 33, 32)));
  return encodedFrom(writer);
}

util::Bytes parseKeyAgreement(const util::Bytes& response) {
  cbor::Reader reader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  TEST_ASSERT_TRUE(reader.next(type));
  assertType(cbor::Type::Map, type);
  TEST_ASSERT_TRUE(reader.enterMap(count));
  util::Bytes pub;
  for (size_t i = 0; i < count; ++i) {
    uint64_t key = 0;
    TEST_ASSERT_TRUE(reader.next(type));
    TEST_ASSERT_TRUE(reader.readUint(key));
    if (key == 0x01) {
      TEST_ASSERT_TRUE(readCosePublic(reader, pub));
    } else {
      TEST_ASSERT_TRUE(reader.skip());
    }
  }
  TEST_ASSERT_TRUE(reader.done());
  TEST_ASSERT_EQUAL_size_t(65, pub.size());
  return pub;
}

bool findUintValue(const util::Bytes& response, uint8_t wanted,
                   uint64_t& value) {
  cbor::Reader reader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  if (!reader.next(type) || type != cbor::Type::Map ||
      !reader.enterMap(count)) {
    return false;
  }
  bool found = false;
  for (size_t i = 0; i < count; ++i) {
    uint64_t key = 0;
    if (!reader.next(type) || type != cbor::Type::Uint ||
        !reader.readUint(key)) {
      return false;
    }
    if (key == wanted) {
      if (!reader.next(type) || type != cbor::Type::Uint ||
          !reader.readUint(value)) {
        return false;
      }
      found = true;
    } else if (!reader.skip()) {
      return false;
    }
  }
  return found && reader.done();
}

bool findBytesValue(const util::Bytes& response, uint8_t wanted,
                    util::Bytes& value) {
  cbor::Reader reader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t count = 0;
  if (!reader.next(type) || type != cbor::Type::Map ||
      !reader.enterMap(count)) {
    return false;
  }
  bool found = false;
  for (size_t i = 0; i < count; ++i) {
    uint64_t key = 0;
    if (!reader.next(type) || type != cbor::Type::Uint ||
        !reader.readUint(key)) {
      return false;
    }
    if (key == wanted) {
      util::ByteSpan raw;
      if (!reader.next(type) || type != cbor::Type::Bytes ||
          !reader.readBytes(raw)) {
        return false;
      }
      value.assign(raw.data, raw.data + raw.size);
      found = true;
    } else if (!reader.skip()) {
      return false;
    }
  }
  return found && reader.done();
}

// Builds {1: protocol, 2: subCommand, [3: COSE key], [4: pinUvAuthParam],
//        [5: newPinEnc], [6: pinHashEnc]}. COSE is already encoded CBOR and is
// spliced in verbatim because the parser expects a map, not a byte string.
util::Bytes pinParams(uint8_t subCommand, const util::Bytes* cose = nullptr,
                      const util::Bytes* authParam = nullptr,
                      const util::Bytes* newPinEnc = nullptr,
                      const util::Bytes* pinHashEnc = nullptr) {
  size_t fields = 2;
  if (cose != nullptr) {
    ++fields;
  }
  if (authParam != nullptr) {
    ++fields;
  }
  if (newPinEnc != nullptr) {
    ++fields;
  }
  if (pinHashEnc != nullptr) {
    ++fields;
  }
  TEST_ASSERT_TRUE(fields <= 6);
  util::Bytes params;
  params.push_back(static_cast<uint8_t>(0xA0 + fields));
  params.insert(params.end(), {0x01, 0x01, 0x02, subCommand});
  if (cose != nullptr) {
    params.push_back(0x03);
    params.insert(params.end(), cose->begin(), cose->end());
  }
  if (authParam != nullptr) {
    TEST_ASSERT_EQUAL_size_t(16, authParam->size());
    params.insert(params.end(), {0x04, 0x50});
    params.insert(params.end(), authParam->begin(), authParam->end());
  }
  if (newPinEnc != nullptr) {
    TEST_ASSERT_EQUAL_size_t(64, newPinEnc->size());
    params.insert(params.end(), {0x05, 0x58, 0x40});
    params.insert(params.end(), newPinEnc->begin(), newPinEnc->end());
  }
  if (pinHashEnc != nullptr) {
    TEST_ASSERT_EQUAL_size_t(16, pinHashEnc->size());
    params.insert(params.end(), {0x06, 0x50});
    params.insert(params.end(), pinHashEnc->begin(), pinHashEnc->end());
  }
  return params;
}

// Same parameters, but with optional key 0x01 absent (the CTAP 2.0 default).
util::Bytes pinParamsWithoutProtocol(uint8_t subCommand,
                                     const util::Bytes* cose = nullptr,
                                     const util::Bytes* authParam = nullptr,
                                     const util::Bytes* newPinEnc = nullptr,
                                     const util::Bytes* pinHashEnc = nullptr) {
  size_t fields = 1;
  if (cose != nullptr) {
    ++fields;
  }
  if (authParam != nullptr) {
    ++fields;
  }
  if (newPinEnc != nullptr) {
    ++fields;
  }
  if (pinHashEnc != nullptr) {
    ++fields;
  }
  TEST_ASSERT_TRUE(fields <= 5);
  util::Bytes params;
  params.push_back(static_cast<uint8_t>(0xA0 + fields));
  params.insert(params.end(), {0x02, subCommand});
  if (cose != nullptr) {
    params.push_back(0x03);
    params.insert(params.end(), cose->begin(), cose->end());
  }
  if (authParam != nullptr) {
    TEST_ASSERT_EQUAL_size_t(16, authParam->size());
    params.insert(params.end(), {0x04, 0x50});
    params.insert(params.end(), authParam->begin(), authParam->end());
  }
  if (newPinEnc != nullptr) {
    TEST_ASSERT_EQUAL_size_t(64, newPinEnc->size());
    params.insert(params.end(), {0x05, 0x58, 0x40});
    params.insert(params.end(), newPinEnc->begin(), newPinEnc->end());
  }
  if (pinHashEnc != nullptr) {
    TEST_ASSERT_EQUAL_size_t(16, pinHashEnc->size());
    params.insert(params.end(), {0x06, 0x50});
    params.insert(params.end(), pinHashEnc->begin(), pinHashEnc->end());
  }
  return params;
}

ctap::Status sendClientPin(fido2::Authenticator& authenticator,
                           const util::Bytes& params, util::Bytes& response) {
  const util::Bytes request = requestWithCommand(0x06, params);
  return ctap::dispatch(spanOf(request), response, authenticator);
}

util::Bytes paddedPin(const char* pin) {
  util::Bytes padded(64, 0);
  const size_t length = std::strlen(pin);
  TEST_ASSERT_TRUE(length <= 63);
  std::memcpy(padded.data(), pin, length);
  return padded;
}

util::Bytes pinHashPrefix(crypto::Crypto& crypto, const char* pin) {
  const util::Bytes digest = crypto.sha256(textSpan(pin));
  TEST_ASSERT_EQUAL_size_t(32, digest.size());
  return util::Bytes(digest.begin(), digest.begin() + 16);
}

util::Bytes sharedSecret(crypto::Crypto& crypto, const util::Bytes& priv,
                         const util::Bytes& peerPub) {
  util::Bytes z;
  TEST_ASSERT_TRUE(crypto.ecdhP256(spanOf(priv), spanOf(peerPub), z));
  const util::Bytes shared = crypto.sha256(spanOf(z));
  TEST_ASSERT_EQUAL_size_t(32, shared.size());
  return shared;
}

util::Bytes authenticate(crypto::Crypto& crypto, util::ByteSpan key,
                         util::ByteSpan message) {
  const util::Bytes mac = crypto.hmacSha256(key, message);
  TEST_ASSERT_EQUAL_size_t(32, mac.size());
  return util::Bytes(mac.begin(), mac.begin() + 16);
}

util::Bytes encryptedBlock(crypto::Crypto& crypto, util::ByteSpan key,
                           util::ByteSpan value) {
  util::Bytes encrypted;
  TEST_ASSERT_TRUE(crypto.aes256CbcEncrypt(key, value, encrypted));
  TEST_ASSERT_EQUAL_size_t(value.size, encrypted.size());
  return encrypted;
}

struct PlatformKey {
  util::Bytes priv;
  util::Bytes pub;
  util::Bytes cose;
};

PlatformKey makePlatformKey(crypto::Crypto& crypto) {
  PlatformKey key;
  TEST_ASSERT_TRUE(crypto.p256KeyPair(key.priv, key.pub));
  key.cose = encodeCosePublic(key.pub);
  return key;
}

// The platform always obtains a fresh key agreement before encapsulating a
// shared secret for setPIN/changePIN/getPINToken.
util::Bytes getSharedSecret(crypto::Crypto& crypto,
                            fido2::Authenticator& authenticator,
                            const PlatformKey& key) {
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(authenticator, pinParams(0x02), response)));
  return sharedSecret(crypto, key.priv, parseKeyAgreement(response));
}

// Runs the full platform side of setPIN.
void setPinViaClientPin(crypto::Crypto& crypto,
                        fido2::Authenticator& authenticator,
                        const PlatformKey& key, const char* pin) {
  const util::Bytes shared = getSharedSecret(crypto, authenticator, key);
  const util::Bytes newPinEnc =
      encryptedBlock(crypto, spanOf(shared), spanOf(paddedPin(pin)));
  const util::Bytes param =
      authenticate(crypto, spanOf(shared), spanOf(newPinEnc));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(
          authenticator, pinParams(0x03, &key.cose, &param, &newPinEnc, nullptr),
          response)));
}

// Runs the full platform side of getPINToken and decrypts the returned token.
util::Bytes tokenViaClientPin(crypto::Crypto& crypto,
                              fido2::Authenticator& authenticator,
                              const PlatformKey& key, const char* pin) {
  const util::Bytes shared = getSharedSecret(crypto, authenticator, key);
  const util::Bytes pinHashEnc = encryptedBlock(
      crypto, spanOf(shared), spanOf(pinHashPrefix(crypto, pin)));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(
          authenticator, pinParams(0x05, &key.cose, nullptr, nullptr, &pinHashEnc),
          response)));
  util::Bytes encryptedToken;
  TEST_ASSERT_TRUE(findBytesValue(response, 0x02, encryptedToken));
  TEST_ASSERT_EQUAL_size_t(16, encryptedToken.size());
  util::Bytes token;
  TEST_ASSERT_TRUE(
      crypto.aes256CbcDecrypt(spanOf(shared), spanOf(encryptedToken), token));
  TEST_ASSERT_EQUAL_size_t(16, token.size());
  return token;
}

util::Bytes wrongPinHashRequest(crypto::Crypto& crypto,
                                fido2::Authenticator& authenticator,
                                const PlatformKey& key, const char* pin) {
  const util::Bytes shared = getSharedSecret(crypto, authenticator, key);
  const util::Bytes pinHashEnc = encryptedBlock(
      crypto, spanOf(shared), spanOf(pinHashPrefix(crypto, pin)));
  return pinParams(0x05, &key.cose, nullptr, nullptr, &pinHashEnc);
}

// {1: 1, 2: 4, 3: COSE, 4: authenticate(newPinEnc || pinHashEnc),
//  5: newPinEnc, 6: pinHashEnc}
util::Bytes changePinParams(const PlatformKey& key, const util::Bytes& param,
                            const util::Bytes& newPinEnc,
                            const util::Bytes& pinHashEnc) {
  util::Bytes params = {0xA6, 0x01, 0x01, 0x02, 0x04, 0x03};
  params.insert(params.end(), key.cose.begin(), key.cose.end());
  params.insert(params.end(), {0x04, 0x50});
  params.insert(params.end(), param.begin(), param.end());
  params.insert(params.end(), {0x05, 0x58, 0x40});
  params.insert(params.end(), newPinEnc.begin(), newPinEnc.end());
  params.insert(params.end(), {0x06, 0x50});
  params.insert(params.end(), pinHashEnc.begin(), pinHashEnc.end());
  return params;
}

void changePinViaClientPin(crypto::Crypto& crypto,
                           fido2::Authenticator& authenticator,
                           const PlatformKey& key, const char* currentPin,
                           const char* newPin) {
  const util::Bytes shared = getSharedSecret(crypto, authenticator, key);
  const util::Bytes newPinEnc =
      encryptedBlock(crypto, spanOf(shared), spanOf(paddedPin(newPin)));
  const util::Bytes pinHashEnc = encryptedBlock(
      crypto, spanOf(shared), spanOf(pinHashPrefix(crypto, currentPin)));
  util::Bytes message(newPinEnc);
  message.insert(message.end(), pinHashEnc.begin(), pinHashEnc.end());
  const util::Bytes param =
      authenticate(crypto, spanOf(shared), spanOf(message));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(
          authenticator, changePinParams(key, param, newPinEnc, pinHashEnc),
          response)));
}

class ClockAuthenticator : public fido2::Authenticator {
 public:
  using fido2::Authenticator::Authenticator;
  uint32_t nowMs() const override { return now; }
  uint32_t now = 0;
};

// Advances the shared clock while a prompt waits, modelling a user who takes
// 15 s before pressing the button inside the 30 s UI window.
class PromptClockUi : public ui::FakeUi {
 public:
  uint32_t* clock = nullptr;

  ui::UiResult confirmRegistration(const std::string& rpId,
                                   const std::string& user) override {
    if (clock != nullptr) {
      *clock += 15000;
    }
    return ui::FakeUi::confirmRegistration(rpId, user);
  }

  ui::UiResult confirmAuthentication(const std::string& rpId,
                                     const std::string& user) override {
    if (clock != nullptr) {
      *clock += 15000;
    }
    return ui::FakeUi::confirmAuthentication(rpId, user);
  }
};

}  // namespace

void test_store_init_refuses_missing_secret_with_existing_data(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  const util::Bytes secret = crypto.random(32);
  TEST_ASSERT_TRUE(backend.write("dev_secret", spanOf(secret)));
  const util::Bytes count = {0x00, 0x00, 0x00, 0x01};
  TEST_ASSERT_TRUE(backend.write("cred_count", spanOf(count)));

  TEST_ASSERT_TRUE(backend.erase("dev_secret"));
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_FALSE(store.init());

  TEST_ASSERT_TRUE(backend.write("dev_secret", spanOf(secret)));
  TEST_ASSERT_TRUE(backend.erase("cred_count"));
  const util::Bytes hash(32, 0x11);
  TEST_ASSERT_TRUE(backend.write("pin_hash", spanOf(hash)));
  TEST_ASSERT_TRUE(backend.erase("dev_secret"));
  storage::CredentialStore pinStore(crypto, backend);
  TEST_ASSERT_FALSE(pinStore.init());
}

void test_pin_uv_token_expires_after_60s(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  ClockAuthenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, key, "1234");

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.pinUvAuthProtocol = 1;
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(request.clientDataHash));
  util::Bytes response;

  authenticator.now = 59999;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, response)));

  authenticator.now = 119999;
  response.clear();
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_AUTH_INVALID),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
}

void test_token_survives_15s_registration_prompt(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  PromptClockUi ui;
  ClockAuthenticator authenticator(crypto, store, ui);
  ui.clock = &authenticator.now;
  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, key, "1234");

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.pinUvAuthProtocol = 1;
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(request.clientDataHash));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_TRUE(response.size() > 0);
  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(1, listed.size());
}

void test_clientpin_get_retries(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          sendClientPin(authenticator, pinParams(0x01), response)));
  uint64_t retries = 8;
  TEST_ASSERT_TRUE(findUintValue(response, 0x03, retries));
  // CTAP2 reports zero retries when no PIN is set so clients offer to create
  // one instead of asking for an existing PIN that cannot possibly match.
  TEST_ASSERT_EQUAL_UINT64(0, retries);
}

void test_clientpin_requires_local_confirmation(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);
  const util::Bytes shared = getSharedSecret(crypto, authenticator, key);
  const util::Bytes newPinEnc =
      encryptedBlock(crypto, spanOf(shared), spanOf(paddedPin("1234")));
  const util::Bytes param =
      authenticate(crypto, spanOf(shared), spanOf(newPinEnc));
  const util::Bytes setPin =
      pinParams(0x03, &key.cose, &param, &newPinEnc, nullptr);

  ui.pushResult(ui::UiResult::Rejected);
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OPERATION_DENIED),
      static_cast<int>(sendClientPin(authenticator, setPin, response)));
  TEST_ASSERT_FALSE(store.pinSet());

  ui.pushResult(ui::UiResult::Timeout);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::USER_ACTION_TIMEOUT),
      static_cast<int>(sendClientPin(authenticator, setPin, response)));
  TEST_ASSERT_FALSE(store.pinSet());

  setPinViaClientPin(crypto, authenticator, key, "1234");
  TEST_ASSERT_TRUE(store.pinSet());

  const util::Bytes tokenShared = getSharedSecret(crypto, authenticator, key);
  const util::Bytes pinHashEnc = encryptedBlock(
      crypto, spanOf(tokenShared), spanOf(pinHashPrefix(crypto, "1234")));
  const util::Bytes getToken =
      pinParams(0x05, &key.cose, nullptr, nullptr, &pinHashEnc);
  ui.pushResult(ui::UiResult::Rejected);
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OPERATION_DENIED),
      static_cast<int>(sendClientPin(authenticator, getToken, response)));
}

void test_clientpin_get_uv_retries(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  // Windows probes getUVRetries (0x07) after getKeyAgreement even for a
  // FIDO_2_0 authenticator that advertises the uv option. It must receive a
  // valid CBOR map instead of CTAP2_ERR_INVALID_PARAMETER.
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(
          sendClientPin(authenticator, pinParams(0x07), response)));
  uint64_t retries = 1;
  TEST_ASSERT_TRUE(findUintValue(response, 0x03, retries));
  TEST_ASSERT_EQUAL_UINT64(0, retries);
}

void test_clientpin_set_and_get_token(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");
  TEST_ASSERT_TRUE(store.verifyPin(textSpan("1234")));

  const util::Bytes token = tokenViaClientPin(crypto, authenticator, key, "1234");
  TEST_ASSERT_EQUAL_size_t(16, token.size());
}

void test_clientpin_wrong_pin_invalid(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");

  const util::Bytes wrongRequest =
      wrongPinHashRequest(crypto, authenticator, key, "9999");
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_INVALID),
      static_cast<int>(
          sendClientPin(authenticator, wrongRequest, response)));
  TEST_ASSERT_EQUAL_UINT8(7, store.pinRetries());
}

void test_clientpin_blocked(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");

  // The fake key agreement key is stable, so every retry can reuse the same
  // encapsulated PIN hash.
  const util::Bytes wrongRequest =
      wrongPinHashRequest(crypto, authenticator, key, "9999");
  util::Bytes response;
  for (int attempt = 0; attempt < 7; ++attempt) {
    TEST_ASSERT_EQUAL_INT(
        static_cast<int>(ctap::Status::PIN_INVALID),
        static_cast<int>(
            sendClientPin(authenticator, wrongRequest, response)));
  }
  TEST_ASSERT_EQUAL_UINT8(1, store.pinRetries());
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_BLOCKED),
      static_cast<int>(sendClientPin(authenticator, wrongRequest, response)));
  TEST_ASSERT_EQUAL_UINT8(0, store.pinRetries());

  // A correct PIN cannot unlock a blocked authenticator.
  const util::Bytes correctRequest =
      wrongPinHashRequest(crypto, authenticator, key, "1234");
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_BLOCKED),
      static_cast<int>(
          sendClientPin(authenticator, correctRequest, response)));
}

void test_clientpin_not_set(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const PlatformKey key = makePlatformKey(crypto);
  const util::Bytes request =
      wrongPinHashRequest(crypto, authenticator, key, "1234");
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_NOT_SET),
      static_cast<int>(sendClientPin(authenticator, request, response)));
}

void test_reset_clears_keys_and_pin(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);

  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, key, "1234");

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.rk = true;
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, response)));

  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::OK),
                        static_cast<int>(authenticator.reset()));
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ui::FakeUi::Prompt::Registration),
                        static_cast<int>(ui.lastPrompt));
  TEST_ASSERT_EQUAL_STRING("factory reset", ui.lastRpId.c_str());
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());

  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(0, records.size());

  // The token issued before reset must no longer authenticate: with no PIN set
  // it is simply ignored and UV stays clear.
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(request.clientDataHash));
  util::Bytes afterReset;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, afterReset)));
  const ParsedAttestation att = parseAttestation(afterReset);
  const ParsedAuthData data = parseAuthData(att.authData);
  TEST_ASSERT_EQUAL_UINT8(0, data.flags & 0x04);

  const util::Bytes request2 =
      wrongPinHashRequest(crypto, authenticator, key, "1234");
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_NOT_SET),
      static_cast<int>(sendClientPin(authenticator, request2, afterReset)));
}

void test_crypto_fake_aes_cbc_hmac(void) {
  crypto::FakeCrypto crypto;
  const util::Bytes key(32, 0x37);
  const util::Bytes plaintext = patternedBytes(64, 1, 3);

  util::Bytes ciphertext;
  TEST_ASSERT_TRUE(
      crypto.aes256CbcEncrypt(spanOf(key), spanOf(plaintext), ciphertext));
  TEST_ASSERT_EQUAL_size_t(64, ciphertext.size());
  TEST_ASSERT_TRUE(plaintext != ciphertext);
  util::Bytes decrypted;
  TEST_ASSERT_TRUE(
      crypto.aes256CbcDecrypt(spanOf(key), spanOf(ciphertext), decrypted));
  assertSameBytes(plaintext, decrypted);

  // Protocol 1 requires 32-byte keys and whole 16-byte blocks.
  const util::Bytes shortKey(16, 0x37);
  util::Bytes unused;
  TEST_ASSERT_FALSE(crypto.aes256CbcEncrypt(spanOf(shortKey), spanOf(plaintext),
                                            unused));
  const util::Bytes oddLength(17, 0x11);
  TEST_ASSERT_FALSE(
      crypto.aes256CbcEncrypt(spanOf(key), spanOf(oddLength), unused));
  TEST_ASSERT_FALSE(
      crypto.aes256CbcDecrypt(spanOf(key), spanOf(oddLength), unused));

  const util::Bytes message = {0x01, 0x02, 0x03};
  const util::Bytes mac = crypto.hmacSha256(spanOf(key), spanOf(message));
  TEST_ASSERT_EQUAL_size_t(32, mac.size());
  assertSameBytes(mac, crypto.hmacSha256(spanOf(key), spanOf(message)));
  const util::Bytes otherKey(32, 0x38);
  TEST_ASSERT_TRUE(mac != crypto.hmacSha256(spanOf(otherKey), spanOf(message)));
}

void test_mbedtls_random_fails_closed_without_drbg_seed(void) {
  crypto::MbedTlsCrypto crypto(crypto::MbedTlsCrypto::NoSeedTag{});
  TEST_ASSERT_TRUE(crypto.random(16).empty());
}

void test_mbedtls_reseed_refreshes_hardware_entropy(void) {
  crypto::MbedTlsCrypto crypto;
  const size_t callsBefore = g_espRandomCalls;
  TEST_ASSERT_TRUE(crypto.reseed());
  TEST_ASSERT_TRUE(g_espRandomCalls > callsBefore);
  TEST_ASSERT_EQUAL_size_t(16, crypto.random(16).size());
}

void test_mbedtls_sha256_hmac_known_answers(void) {
  crypto::MbedTlsCrypto crypto;
  const util::Bytes abc = {'a', 'b', 'c'};
  assertSameBytes(
      mbedHex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
      crypto.sha256(spanOf(abc)));

  const util::Bytes key = {'J', 'e', 'f', 'e'};
  const char* message = "what do ya want for nothing?";
  assertSameBytes(
      mbedHex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
      crypto.hmacSha256(
          spanOf(key),
          spanOf(reinterpret_cast<const uint8_t*>(message), std::strlen(message))));
}

void test_mbedtls_aes_cbc_gcm_known_answers(void) {
  crypto::MbedTlsCrypto crypto;

  // NIST AES-256-CBC KAT #7: zero key and zero IV (PIN/UV protocol 1 layout).
  const util::Bytes zeroKey(32, 0);
  const util::Bytes cbcPlain =
      mbedHex("761c1fe41a18acf20d241650611d90f1");
  const util::Bytes cbcExpected =
      mbedHex("623a52fcea5d443e48d9181ab32c7421");
  util::Bytes cbcCipher;
  TEST_ASSERT_TRUE(crypto.aes256CbcEncrypt(spanOf(zeroKey), spanOf(cbcPlain),
                                           cbcCipher));
  assertSameBytes(cbcExpected, cbcCipher);
  util::Bytes cbcDecrypted;
  TEST_ASSERT_TRUE(crypto.aes256CbcDecrypt(spanOf(zeroKey), spanOf(cbcCipher),
                                           cbcDecrypted));
  assertSameBytes(cbcPlain, cbcDecrypted);

  // NIST GCM AES-256 test case 5: 12-byte nonce with additional data.
  const util::Bytes gcmKey = mbedHex(
      "feffe9928665731c6d6a8f9467308308"
      "feffe9928665731c6d6a8f9467308308");
  const util::Bytes iv = mbedHex("cafebabefacedbaddecaf888");
  const util::Bytes aad = mbedHex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
  const util::Bytes plain = mbedHex(
      "d9313225f88406e5a55909c5aff5269a"
      "86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525"
      "b16aedf5aa0de657ba637b39");
  const util::Bytes expectedCipher = mbedHex(
      "522dc1f099567d07f47f37a32a84427d"
      "643a8cdcbfe5c0c97598a2bd2555d1aa"
      "8cb08e48590dbb3da7b08b1056828838"
      "c5f61e6393ba7a0abcc9f662");
  const util::Bytes expectedTag =
      mbedHex("76fc6ece0f4e1768cddf8853bb2d551b");

  const util::Bytes sealed =
      crypto.aesGcmEncrypt(spanOf(gcmKey), spanOf(iv), spanOf(aad), spanOf(plain));
  TEST_ASSERT_EQUAL_size_t(expectedCipher.size() + expectedTag.size(),
                           sealed.size());
  assertEncoded(expectedCipher, util::ByteSpan(sealed.data(), expectedCipher.size()));
  assertEncoded(expectedTag, util::ByteSpan(sealed.data() + expectedCipher.size(),
                                            expectedTag.size()));

  util::Bytes opened;
  TEST_ASSERT_TRUE(crypto.aesGcmDecrypt(spanOf(gcmKey), spanOf(iv), spanOf(aad),
                                        spanOf(sealed), opened));
  assertSameBytes(plain, opened);

  util::Bytes tampered = sealed;
  tampered.back() ^= 0x01;
  TEST_ASSERT_FALSE(crypto.aesGcmDecrypt(spanOf(gcmKey), spanOf(iv), spanOf(aad),
                                         spanOf(tampered), opened));
  TEST_ASSERT_EQUAL_size_t(0, opened.size());
}

void test_mbedtls_decrypt_failure_wipes_plaintext_buffer(void) {
  crypto::MbedTlsCrypto crypto;
  const util::Bytes gcmKey(32, 0x22);
  const util::Bytes iv(12, 0x33);
  const util::Bytes aad(4, 0x44);
  const util::Bytes block(16, 0x55);
  const util::Bytes sealed =
      crypto.aesGcmEncrypt(spanOf(gcmKey), spanOf(iv), spanOf(aad), spanOf(block));
  TEST_ASSERT_EQUAL_size_t(block.size() + 16, sealed.size());
  util::Bytes tampered = sealed;
  tampered.back() ^= 0x01;

  const util::Bytes secretChunk(16, 0xAB);
  util::Bytes oldPlaintext;
  for (int i = 0; i < 4; ++i) {
    oldPlaintext.insert(oldPlaintext.end(), secretChunk.begin(),
                        secretChunk.end());
  }

  // Auth failure after output is allocated must not leave the old secret in
  // the retained buffer when the vector is released.
  bool gcmOk = true;
  size_t gcmLeaks = 0;
  {
    util::Bytes plaintext = oldPlaintext;
    beginWipeProbe(spanOf(secretChunk));
    gcmOk = crypto.aesGcmDecrypt(spanOf(gcmKey), spanOf(iv), spanOf(aad),
                                 spanOf(tampered), plaintext);
    TEST_ASSERT_EQUAL_size_t(0, plaintext.size());
  }
  gcmLeaks = endWipeProbe();
  TEST_ASSERT_FALSE(gcmOk);
  TEST_ASSERT_EQUAL_size_t(0, gcmLeaks);

  // Early CBC validation failure also releases a caller-provided buffer.
  const util::Bytes oddCipher(17, 0x66);
  const util::Bytes cbcKey(32, 0x77);
  bool cbcOk = true;
  size_t cbcLeaks = 0;
  {
    util::Bytes plaintext = oldPlaintext;
    beginWipeProbe(spanOf(secretChunk));
    cbcOk = crypto.aes256CbcDecrypt(spanOf(cbcKey), spanOf(oddCipher),
                                    plaintext);
    TEST_ASSERT_EQUAL_size_t(0, plaintext.size());
  }
  cbcLeaks = endWipeProbe();
  TEST_ASSERT_FALSE(cbcOk);
  TEST_ASSERT_EQUAL_size_t(0, cbcLeaks);
}

void test_mbedtls_ecdsa_ecdh_known_answers(void) {
  crypto::MbedTlsCrypto crypto;

  // RFC 4754 P-256 vector: fixed r/s over SHA-256("abc").
  const util::Bytes x = mbedHex(
      "2442a5cc0ecd015fa3ca31dc8e2bbc70"
      "bf42d60cbca20085e0822cb04235e970");
  const util::Bytes y = mbedHex(
      "6fc98bd7e50211a4a27102fa3549df79"
      "ebcb4bf246b80945cddfe7d509bbfd7d");
  util::Bytes pub{0x04};
  pub.insert(pub.end(), x.begin(), x.end());
  pub.insert(pub.end(), y.begin(), y.end());
  const util::Bytes signature = mbedDerSignature(
      mbedHex("cb28e0999b9c7715fd0a80d8e47a77079716cbbf917dd72e97566ea1c066957c"),
      mbedHex("86fa3bb4e26cad5bf90b7f81899256ce7594bb1ea0c89212748bff3b3d5b0315"));
  util::Bytes hash =
      mbedHex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  mbedtls_ecdsa_context ctx;
  mbedtls_ecdsa_init(&ctx);
  TEST_ASSERT_EQUAL_INT(0, mbedtls_ecp_group_load(&ctx.grp,
                                                  MBEDTLS_ECP_DP_SECP256R1));
  TEST_ASSERT_EQUAL_INT(
      0, mbedtls_ecp_point_read_binary(&ctx.grp, &ctx.Q, pub.data(), pub.size()));
  TEST_ASSERT_EQUAL_INT(0, mbedtls_ecdsa_read_signature(
                               &ctx, hash.data(), hash.size(), signature.data(),
                               signature.size()));
  hash.back() ^= 0x01;
  TEST_ASSERT_TRUE(mbedtls_ecdsa_read_signature(
                       &ctx, hash.data(), hash.size(), signature.data(),
                       signature.size()) != 0);
  mbedtls_ecdsa_free(&ctx);

  // RFC 5903 P-256 ECDH vector: x coordinate of dA * Qb.
  const util::Bytes privA = mbedHex(
      "c88f01f510d9ac3f70a292daa2316de5"
      "44e9aab8afe84049c62a9c57862d1433");
  util::Bytes pubB{0x04};
  const util::Bytes xB = mbedHex(
      "d12dfb5289c8d4f81208b70270398c34"
      "2296970a0bccb74c736fc7554494bf63");
  const util::Bytes yB = mbedHex(
      "56fbf3ca366cc23e8157854c13c58d6a"
      "ac23f046ada30f8353e74f33039872ab");
  pubB.insert(pubB.end(), xB.begin(), xB.end());
  pubB.insert(pubB.end(), yB.begin(), yB.end());
  util::Bytes shared;
  TEST_ASSERT_TRUE(crypto.ecdhP256(spanOf(privA), spanOf(pubB), shared));
  assertSameBytes(
      mbedHex("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de"),
      shared);
}

void test_mbedtls_platform_key_is_fresh(void) {
  crypto::MbedTlsCrypto crypto;
  util::Bytes firstPriv;
  util::Bytes firstPub;
  util::Bytes secondPriv;
  util::Bytes secondPub;
  TEST_ASSERT_TRUE(crypto.p256KeyPair(firstPriv, firstPub));
  TEST_ASSERT_TRUE(crypto.p256KeyPair(secondPriv, secondPub));
  TEST_ASSERT_EQUAL_size_t(32, firstPriv.size());
  TEST_ASSERT_EQUAL_size_t(65, firstPub.size());
  for (uint8_t byte : firstPriv) {
    TEST_ASSERT_TRUE(byte != 0);
  }
  TEST_ASSERT_TRUE(firstPriv != secondPriv);
  TEST_ASSERT_TRUE(firstPub != secondPub);
}

void test_clientpin_setpin_policy_and_protocol(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);

  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(authenticator, pinParams(0x02), response)));
  const util::Bytes shared = sharedSecret(crypto, key.priv, parseKeyAgreement(response));

  // The key agreement response is a COSE_Key with exactly kty/alg/crv/x/y.
  cbor::Reader coseReader(spanOf(response));
  cbor::Type type = cbor::Type::Null;
  size_t fields = 0;
  TEST_ASSERT_TRUE(coseReader.next(type));
  TEST_ASSERT_TRUE(coseReader.enterMap(fields));
  TEST_ASSERT_EQUAL_size_t(1, fields);
  uint64_t wrapperKey = 0;
  TEST_ASSERT_TRUE(coseReader.readUint(wrapperKey));
  TEST_ASSERT_EQUAL_UINT64(0x01, wrapperKey);
  TEST_ASSERT_TRUE(coseReader.next(type));
  assertType(cbor::Type::Map, type);
  TEST_ASSERT_TRUE(coseReader.enterMap(fields));
  TEST_ASSERT_EQUAL_size_t(5, fields);
  for (size_t i = 0; i < fields; ++i) {
    if (!coseReader.next(type)) {
      TEST_FAIL_MESSAGE("truncated COSE key");
    }
    int64_t coseKey = 0;
    if (type == cbor::Type::Uint) {
      uint64_t raw = 0;
      TEST_ASSERT_TRUE(coseReader.readUint(raw));
      coseKey = static_cast<int64_t>(raw);
    } else {
      TEST_ASSERT_TRUE(coseReader.readInt(coseKey));
    }
    if (coseKey == 1) {
      uint64_t kty = 0;
      TEST_ASSERT_TRUE(coseReader.readUint(kty));
      TEST_ASSERT_EQUAL_UINT64(2, kty);
    } else if (coseKey == 3) {
      int64_t alg = 0;
      TEST_ASSERT_TRUE(coseReader.readInt(alg));
      TEST_ASSERT_EQUAL_INT64(-25, alg);
    } else if (coseKey == -1) {
      uint64_t crv = 0;
      TEST_ASSERT_TRUE(coseReader.readUint(crv));
      TEST_ASSERT_EQUAL_UINT64(1, crv);
    } else {
      TEST_ASSERT_TRUE(coseReader.skip());
    }
  }

  const util::Bytes shortPinEnc =
      encryptedBlock(crypto, spanOf(shared), spanOf(paddedPin("123")));
  const util::Bytes shortParam =
      authenticate(crypto, spanOf(shared), spanOf(shortPinEnc));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_POLICY_VIOLATION),
      static_cast<int>(sendClientPin(
          authenticator,
          pinParams(0x03, &key.cose, &shortParam, &shortPinEnc, nullptr),
          response)));

  // Unsupported protocol and the 63-byte maximum.
  const util::Bytes badProtocol = {0xA2, 0x01, 0x02, 0x02, 0x03};
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::INVALID_PARAMETER),
      static_cast<int>(
          sendClientPin(authenticator, badProtocol, response)));

  setPinViaClientPin(crypto, authenticator, key, "1234");
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_AUTH_INVALID),
      static_cast<int>(sendClientPin(
          authenticator,
          pinParams(0x03, &key.cose, &shortParam, &shortPinEnc, nullptr),
          response)));
}

void test_clientpin_change_pin(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);

  setPinViaClientPin(crypto, authenticator, key, "1234");
  const util::Bytes oldToken =
      tokenViaClientPin(crypto, authenticator, key, "1234");
  changePinViaClientPin(crypto, authenticator, key, "1234", "5678");

  TEST_ASSERT_TRUE(store.verifyPin(textSpan("5678")));
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());

  // A token issued before changePIN is invalidated.
  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(oldToken), spanOf(request.clientDataHash));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_AUTH_INVALID),
      static_cast<int>(authenticator.makeCredential(request, response)));

  // The old PIN no longer works; the new one does.
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_INVALID),
      static_cast<int>(sendClientPin(
          authenticator, wrongPinHashRequest(crypto, authenticator, key, "1234"),
          response)));
  const util::Bytes newToken =
      tokenViaClientPin(crypto, authenticator, key, "5678");
  TEST_ASSERT_EQUAL_size_t(16, newToken.size());
}

void test_makecredential_uv_with_verified_token(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, key, "1234");

  ctap::MakeCredentialRequest request = baseMakeCredentialRequest();
  request.pinUvAuthProtocol = 1;
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(request.clientDataHash));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(request, response)));
  const ParsedAuthData verified =
      parseAuthData(parseAttestation(response).authData);
  TEST_ASSERT_TRUE((verified.flags & 0x04) != 0);

  // An invalid HMAC must fail before any user interaction or state change.
  const int callsBefore = ui.calls;
  request.pinUvAuthParam[0] ^= 0x01;
  response.clear();
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_AUTH_INVALID),
      static_cast<int>(authenticator.makeCredential(request, response)));
  TEST_ASSERT_EQUAL_INT(callsBefore, ui.calls);
  TEST_ASSERT_EQUAL_size_t(0, response.size());

  // A PIN set means uv=true cannot be honoured without a token.
  request.pinUvAuthParam.clear();
  request.uv = true;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_REQUIRED),
      static_cast<int>(authenticator.makeCredential(request, response)));
}

void test_getassertion_uv_with_verified_token(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, key, "1234");

  ctap::MakeCredentialRequest create = baseMakeCredentialRequest();
  create.pinUvAuthProtocol = 1;
  create.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(create.clientDataHash));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.makeCredential(create, response)));
  const util::Bytes credentialId = parseAuthData(parseAttestation(response).authData).credentialId;

  ctap::GetAssertionRequest request;
  request.rpId = "example.com";
  request.clientDataHash.assign(32, 0x5A);
  request.allowList.push_back(credentialId);
  request.pinUvAuthProtocol = 1;
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(request.clientDataHash));
  response.clear();
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  const ParsedAssertion assertion = parseAssertion(response);
  const ParsedAssertionAuthData data =
      parseAssertionAuthData(assertion.authData);
  TEST_ASSERT_TRUE((data.flags & 0x04) != 0);
  TEST_ASSERT_EQUAL_STRING("alice", assertion.userName.c_str());
  TEST_ASSERT_EQUAL_STRING("Alice", assertion.userDisplayName.c_str());

  request.pinUvAuthParam[0] ^= 0x01;
  response.clear();
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_AUTH_INVALID),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());

  request.pinUvAuthParam.clear();
  request.uv = true;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_REQUIRED),
      static_cast<int>(authenticator.getAssertion(request, response)));
}

void test_disconnect_cancel_clears_pending_private_keys(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  PendingAssertionProbe authenticator(crypto, store, ui);
  authenticator.seedTwoKeys();
  uint8_t* firstKey = const_cast<uint8_t*>(authenticator.keyAt(0).data());

  // cancel() destroys the pending vectors, so observe the same wipe they get
  // before their storage is released; reading firstKey afterwards is a UAF.
  authenticator.wipeFrom(0);
  for (size_t i = 0; i < 32; ++i) {
    TEST_ASSERT_EQUAL_HEX8(0, firstKey[i]);
  }

  // Mirrors FidoBle: onDisconnect() sets the flag on the BLE task, loop()
  // consumes it on the main task and cancels the pending CTAP operation.
  util::CancelFlag disconnect;
  disconnect.request();
  if (disconnect.consume()) {
    authenticator.cancel();
  }

  TEST_ASSERT_EQUAL_size_t(0, authenticator.pendingCount());
  util::Bytes response;
  TEST_ASSERT_EQUAL_HEX8(
      0x30, ctap::statusCode(authenticator.getNextAssertion(response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());
}

void test_token_survives_15s_authentication_prompt(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes key = patternedBytes(32, 5, 12);
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      key, id, "example.com", "alice")));

  PromptClockUi ui;
  ClockAuthenticator authenticator(crypto, store, ui);
  ui.clock = &authenticator.now;
  const PlatformKey platformKey = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, platformKey, "1234");
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, platformKey, "1234");

  ctap::GetAssertionRequest request = baseGetAssertionRequest();
  request.allowList.push_back(id);
  request.pinUvAuthProtocol = 1;
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(request.clientDataHash));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_TRUE(response.size() > 0);
  const ParsedAssertion parsed = parseAssertion(response);
  TEST_ASSERT_TRUE(
      (parseAssertionAuthData(parsed.authData).flags & 0x04) != 0);

  storage::CredentialRecord record;
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(id), record));
  TEST_ASSERT_EQUAL_UINT32(8, record.signCount);
}

void test_reset_denied_keeps_state(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");

  ui.pushResult(ui::UiResult::Timeout);
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::USER_ACTION_TIMEOUT),
                        static_cast<int>(authenticator.reset()));
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());

  ui.pushResult(ui::UiResult::Rejected);
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::OPERATION_DENIED),
                        static_cast<int>(authenticator.reset()));
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());

  // PIN state survived both refusals, so getPINToken still succeeds.
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, key, "1234");
  TEST_ASSERT_EQUAL_size_t(16, token.size());
}

void test_reset_window_starts_at_mark_boot_ready(void) {
  crypto::FakeCrypto crypto;
  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  const util::Bytes key = patternedBytes(32, 27, 2);

  storage::MemoryStorageBackend lateBackend;
  storage::CredentialStore lateStore(crypto, lateBackend);
  TEST_ASSERT_TRUE(lateStore.init());
  TEST_ASSERT_TRUE(lateStore.setPin(spanOf(pin)));
  TEST_ASSERT_TRUE(lateStore.save(sampleCredential(
      key, lateStore.makeCredentialId(spanOf(key)), "example.com", "alice")));
  ui::FakeUi lateUi;
  ClockAuthenticator late(crypto, lateStore, lateUi);
  late.now = 5000;
  late.markBootReady();
  late.now = 16000;  // 11 s after BLE became ready
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::NOT_ALLOWED),
                        static_cast<int>(late.reset()));
  TEST_ASSERT_EQUAL_INT(0, lateUi.calls);
  TEST_ASSERT_TRUE(lateStore.verifyPin(spanOf(pin)));
  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(lateStore.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(1, records.size());

  storage::MemoryStorageBackend earlyBackend;
  storage::CredentialStore earlyStore(crypto, earlyBackend);
  TEST_ASSERT_TRUE(earlyStore.init());
  TEST_ASSERT_TRUE(earlyStore.setPin(spanOf(pin)));
  TEST_ASSERT_TRUE(earlyStore.save(sampleCredential(
      key, earlyStore.makeCredentialId(spanOf(key)), "example.com", "alice")));
  ui::FakeUi earlyUi;
  earlyUi.pushResult(ui::UiResult::Approved);
  ClockAuthenticator early(crypto, earlyStore, earlyUi);
  early.now = 5000;
  early.markBootReady();
  early.now = 14000;  // 9 s after BLE became ready
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::OK),
                        static_cast<int>(early.reset()));
  records.clear();
  TEST_ASSERT_TRUE(earlyStore.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(0, records.size());
}

void test_reset_only_inside_power_on_window(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));
  const util::Bytes key = patternedBytes(32, 27, 1);
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      key, store.makeCredentialId(spanOf(key)), "example.com", "alice")));

  // The 10 s window has passed since power-on: no prompt, no state change.
  ui::FakeUi lateUi;
  ClockAuthenticator late(crypto, store, lateUi);
  late.now = 20000;
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::NOT_ALLOWED),
                        static_cast<int>(late.reset()));
  TEST_ASSERT_EQUAL_INT(0, lateUi.calls);
  TEST_ASSERT_EQUAL_UINT(0, lateUi.idleCalls);
  TEST_ASSERT_TRUE(store.verifyPin(spanOf(pin)));
  TEST_ASSERT_EQUAL_UINT8(8, store.pinRetries());
  std::vector<storage::CredentialRecord> records;
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(1, records.size());

  // A fresh power-on instance may still reset the same state.
  ui::FakeUi earlyUi;
  ClockAuthenticator early(crypto, store, earlyUi);
  early.now = 0;
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::OK),
                        static_cast<int>(early.reset()));
  TEST_ASSERT_EQUAL_INT(1, earlyUi.calls);
  TEST_ASSERT_FALSE(store.pinSet());
  records.clear();
  TEST_ASSERT_TRUE(store.findByRpId("example.com", records));
  TEST_ASSERT_EQUAL_size_t(0, records.size());
}

void test_clientpin_protocol_omitted_defaults_to_1(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);

  // Key 0x01 is optional: getKeyAgreement and setPIN must behave exactly as
  // with an explicit protocol 1.
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(
          authenticator, pinParamsWithoutProtocol(0x02), response)));
  const util::Bytes shared =
      sharedSecret(crypto, key.priv, parseKeyAgreement(response));

  const util::Bytes newPinEnc =
      encryptedBlock(crypto, spanOf(shared), spanOf(paddedPin("1234")));
  const util::Bytes param =
      authenticate(crypto, spanOf(shared), spanOf(newPinEnc));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(
          authenticator,
          pinParamsWithoutProtocol(0x03, &key.cose, &param, &newPinEnc, nullptr),
          response)));
  TEST_ASSERT_TRUE(store.verifyPin(textSpan("1234")));

  // getPINToken without key 0x01 must also succeed and return a token.
  const util::Bytes pinHashEnc = encryptedBlock(
      crypto, spanOf(shared), spanOf(pinHashPrefix(crypto, "1234")));
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(sendClientPin(
          authenticator,
          pinParamsWithoutProtocol(0x05, &key.cose, nullptr, nullptr,
                                   &pinHashEnc),
          response)));
  util::Bytes encryptedToken;
  TEST_ASSERT_TRUE(findBytesValue(response, 0x02, encryptedToken));
  util::Bytes token;
  TEST_ASSERT_TRUE(
      crypto.aes256CbcDecrypt(spanOf(shared), spanOf(encryptedToken), token));
  TEST_ASSERT_EQUAL_size_t(16, token.size());
}

void test_getassertion_failed_reauth_clears_pending(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ui::FakeUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const PlatformKey key = makePlatformKey(crypto);
  setPinViaClientPin(crypto, authenticator, key, "1234");
  const util::Bytes token =
      tokenViaClientPin(crypto, authenticator, key, "1234");

  // Two discoverable credentials for one RP leave a pending sequence after
  // the first assertion is issued.
  for (int i = 0; i < 2; ++i) {
    ctap::MakeCredentialRequest create = baseMakeCredentialRequest();
    create.rk = true;
    create.userName = (i == 0) ? "alice" : "bob";
    create.userId = util::Bytes{static_cast<uint8_t>(0x40 + i)};
    create.pinUvAuthProtocol = 1;
    create.pinUvAuthParam =
        authenticate(crypto, spanOf(token), spanOf(create.clientDataHash));
    util::Bytes response;
    TEST_ASSERT_EQUAL_INT(
        static_cast<int>(ctap::Status::OK),
        static_cast<int>(authenticator.makeCredential(create, response)));
  }

  ctap::GetAssertionRequest request;
  request.rpId = "example.com";
  request.clientDataHash.assign(32, 0x5A);
  request.pinUvAuthProtocol = 1;
  request.pinUvAuthParam =
      authenticate(crypto, spanOf(token), spanOf(request.clientDataHash));
  util::Bytes response;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(authenticator.getAssertion(request, response)));
  const ParsedAssertion first = parseAssertion(response);
  // FakeUi's default is an explicit choice of the first account, so only one
  // assertion is issued and no getNextAssertion sequence is left behind.
  TEST_ASSERT_FALSE(first.hasNumberOfCredentials);

  // A failed re-authentication must discard the stale sequence.
  request.pinUvAuthParam[0] ^= 0x01;
  response.clear();
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::PIN_AUTH_INVALID),
      static_cast<int>(authenticator.getAssertion(request, response)));
  TEST_ASSERT_EQUAL_size_t(0, response.size());

  util::Bytes next;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(authenticator.getNextAssertion(next)));
  TEST_ASSERT_EQUAL_size_t(0, next.size());
}

// A UI prompt must never outlive the 30 s CTAP user-action window. Keep the
// assertion at file scope so a change to the pinned constant breaks the native
// build even if every individual test happens to pass.
static_assert(ui::UI_TIMEOUT_MS == 30000,
              "UI_TIMEOUT_MS must remain 30 seconds");

namespace {

// Counts the side effect that only an approval may cause: the authenticator
// proceeding to mint a credential or sign an assertion. Both timeout and
// explicit rejection must leave this at zero.
class ApprovalCountingUi final : public ui::FakeUi {
 public:
  ui::UiResult confirmRegistration(const std::string& rpId,
                                   const std::string& user) override {
    const ui::UiResult result = ui::FakeUi::confirmRegistration(rpId, user);
    if (result == ui::UiResult::Approved) {
      ++approvals;
    }
    return result;
  }

  ui::UiResult confirmAuthentication(const std::string& rpId,
                                     const std::string& user) override {
    const ui::UiResult result = ui::FakeUi::confirmAuthentication(rpId, user);
    if (result == ui::UiResult::Approved) {
      ++approvals;
    }
    return result;
  }

  int approvals = 0;
};

}  // namespace

void test_ui_timeout_and_cancel(void) {
  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  ApprovalCountingUi ui;
  fido2::Authenticator authenticator(crypto, store, ui);
  const ctap::MakeCredentialRequest make = baseMakeCredentialRequest();

  ui.pushResult(ui::UiResult::Timeout);
  util::Bytes timedOut;
  TEST_ASSERT_EQUAL_HEX8(0x2F,
                         ctap::statusCode(authenticator.makeCredential(make, timedOut)));
  TEST_ASSERT_EQUAL_size_t(0, timedOut.size());
  TEST_ASSERT_EQUAL_INT(0, ui.approvals);
  assertNoCredentials(store);

  ui.pushResult(ui::UiResult::Rejected);
  util::Bytes rejected;
  TEST_ASSERT_EQUAL_HEX8(0x27,
                         ctap::statusCode(authenticator.makeCredential(make, rejected)));
  TEST_ASSERT_EQUAL_size_t(0, rejected.size());
  TEST_ASSERT_EQUAL_INT(0, ui.approvals);
  assertNoCredentials(store);

  // A host CANCEL is not a local rejection: CTAP reports KEEPALIVE_CANCEL and
  // still creates nothing.
  ui.pushResult(ui::UiResult::Canceled);
  util::Bytes hostCanceled;
  TEST_ASSERT_EQUAL_HEX8(
      ctap::statusCode(ctap::Status::KEEPALIVE_CANCEL),
      ctap::statusCode(authenticator.makeCredential(make, hostCanceled)));
  TEST_ASSERT_EQUAL_size_t(0, hostCanceled.size());
  TEST_ASSERT_EQUAL_INT(0, ui.approvals);
  assertNoCredentials(store);

  // The same fail-closed rule applies to the signing prompt.
  const util::Bytes key = patternedBytes(32, 5, 11);
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes id = store.makeCredentialId(spanOf(key), spanOf(rpHash));
  TEST_ASSERT_TRUE(store.save(sampleCredential(key, id, "example.com", "alice")));
  const ctap::GetAssertionRequest get = baseGetAssertionRequest();

  ui.pushResult(ui::UiResult::Timeout);
  util::Bytes assertionTimedOut;
  TEST_ASSERT_EQUAL_HEX8(0x2F,
                         ctap::statusCode(authenticator.getAssertion(get, assertionTimedOut)));
  TEST_ASSERT_EQUAL_size_t(0, assertionTimedOut.size());
  TEST_ASSERT_EQUAL_INT(0, ui.approvals);

  ui.pushResult(ui::UiResult::Rejected);
  util::Bytes assertionRejected;
  TEST_ASSERT_EQUAL_HEX8(0x27,
                         ctap::statusCode(authenticator.getAssertion(get, assertionRejected)));
  TEST_ASSERT_EQUAL_size_t(0, assertionRejected.size());
  TEST_ASSERT_EQUAL_INT(0, ui.approvals);

  ui.pushResult(ui::UiResult::Canceled);
  util::Bytes assertionCanceled;
  TEST_ASSERT_EQUAL_HEX8(
      ctap::statusCode(ctap::Status::KEEPALIVE_CANCEL),
      ctap::statusCode(authenticator.getAssertion(get, assertionCanceled)));
  TEST_ASSERT_EQUAL_size_t(0, assertionCanceled.size());
  TEST_ASSERT_EQUAL_INT(0, ui.approvals);
}

void test_account_button_map(void) {
  // All screens confirm with A. On the account picker B moves forward and C
  // moves back; C hold remains the separate power-off gesture.
  TEST_ASSERT_TRUE(ui::accountButton(0) == ui::AccountButton::Confirm);
  TEST_ASSERT_TRUE(ui::accountButton(1) == ui::AccountButton::Next);
  TEST_ASSERT_TRUE(ui::accountButton(2) == ui::AccountButton::Previous);
  TEST_ASSERT_TRUE(ui::accountButton(3) == ui::AccountButton::None);
}

void test_m5ui_registration_badge_matches_action(void) {
  TEST_ASSERT_EQUAL_STRING("Register", ui::registrationBadge("example.com"));
  TEST_ASSERT_EQUAL_STRING("Set PIN", ui::registrationBadge("Set PIN"));
  TEST_ASSERT_EQUAL_STRING("Change PIN", ui::registrationBadge("Change PIN"));
  TEST_ASSERT_EQUAL_STRING("Get PIN token",
                           ui::registrationBadge("Get PIN token"));
  TEST_ASSERT_EQUAL_STRING("Select device",
                           ui::registrationBadge("Select device"));
  TEST_ASSERT_EQUAL_STRING("Factory reset",
                           ui::registrationBadge("factory reset"));
}

void test_ui_select_account_index_convention(void) {
  // Named negative codes let the UI report cancel/timeout without returning a
  // plausible-looking account index. Callers only accept >= 0.
  TEST_ASSERT_EQUAL_INT(-1, ui::M5Ui::kAccountRejected);
  TEST_ASSERT_EQUAL_INT(-2, ui::M5Ui::kAccountTimeout);
  TEST_ASSERT_EQUAL_INT(-3, ui::M5Ui::kAccountCanceled);
  TEST_ASSERT_TRUE(ui::M5Ui::kAccountRejected < 0);
  TEST_ASSERT_TRUE(ui::M5Ui::kAccountTimeout < 0);
  TEST_ASSERT_TRUE(ui::M5Ui::kAccountCanceled < 0);

  crypto::FakeCrypto crypto;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(crypto, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes rpHash = crypto.sha256(textSpan("example.com"));
  const util::Bytes keyA = patternedBytes(32, 2, 11);
  const util::Bytes keyB = patternedBytes(32, 2, 12);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA), spanOf(rpHash));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB), spanOf(rpHash));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyA, idA, "example.com", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "example.com", "bob")));
  const ctap::GetAssertionRequest request = baseGetAssertionRequest();

  // A non-negative return is a zero-based index into the shown names.
  ui::FakeUi selectedUi;
  selectedUi.selection = 1;
  TEST_ASSERT_EQUAL_INT(1, selectedUi.selectAccount(std::vector<std::string>{"alice", "bob"}));
  fido2::Authenticator selected(crypto, store, selectedUi);
  util::Bytes selectedResponse;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OK),
      static_cast<int>(selected.getAssertion(request, selectedResponse)));
  const ParsedAssertion chosen = parseAssertion(selectedResponse);
  TEST_ASSERT_EQUAL_size_t(idB.size(), chosen.credentialId.size());
  TEST_ASSERT_EQUAL_UINT8_ARRAY(idB.data(), chosen.credentialId.data(), idB.size());
  TEST_ASSERT_TRUE(chosen.hasUserSelected);
  TEST_ASSERT_TRUE(chosen.userSelected);
  // An explicit UI choice selects one credential. The host must not be told
  // that more assertions follow, or it will call getNextAssertion for every
  // other account and prompt the user again for each one.
  TEST_ASSERT_FALSE(chosen.hasNumberOfCredentials);
  util::Bytes noNext;
  TEST_ASSERT_EQUAL_INT(static_cast<int>(ctap::Status::NOT_ALLOWED),
                       static_cast<int>(selected.getNextAssertion(noNext)));

  // A picker timeout ends the command; no assertion and no approval prompt.
  ui::FakeUi timedOutUi;
  timedOutUi.selection = ui::M5Ui::kAccountTimeout;
  fido2::Authenticator timedOutAuth(crypto, store, timedOutUi);
  util::Bytes timedOutResponse;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::USER_ACTION_TIMEOUT),
      static_cast<int>(timedOutAuth.getAssertion(request, timedOutResponse)));
  TEST_ASSERT_EQUAL_size_t(0, timedOutResponse.size());
  TEST_ASSERT_EQUAL_INT(1, timedOutUi.calls);  // picker only

  // B-hold is a deliberate refusal, not a "pick the first one" shortcut. No
  // follow-up prompt may appear after the picker is rejected.
  ui::FakeUi rejectedUi;
  rejectedUi.selection = ui::M5Ui::kAccountRejected;
  fido2::Authenticator rejectedAuth(crypto, store, rejectedUi);
  util::Bytes rejectedResponse;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::OPERATION_DENIED),
      static_cast<int>(rejectedAuth.getAssertion(request, rejectedResponse)));
  TEST_ASSERT_EQUAL_size_t(0, rejectedResponse.size());
  TEST_ASSERT_EQUAL_INT(1, rejectedUi.calls);

  // Host cancel is distinct from B-hold and ends the pending sequence without
  // a second prompt or a signature.
  ui::FakeUi canceledUi;
  canceledUi.selection = ui::M5Ui::kAccountCanceled;
  fido2::Authenticator canceledAuth(crypto, store, canceledUi);
  util::Bytes canceledResponse;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::KEEPALIVE_CANCEL),
      static_cast<int>(canceledAuth.getAssertion(request, canceledResponse)));
  TEST_ASSERT_EQUAL_size_t(0, canceledResponse.size());
  TEST_ASSERT_EQUAL_INT(1, canceledUi.calls);
  util::Bytes noNextAfterCancel;
  TEST_ASSERT_EQUAL_INT(
      static_cast<int>(ctap::Status::NOT_ALLOWED),
      static_cast<int>(canceledAuth.getNextAssertion(noNextAfterCancel)));
}

void test_statusformat_battery_percent(void) {
  TEST_ASSERT_EQUAL_STRING("--", ui::formatBatteryPercent(-1).c_str());
  TEST_ASSERT_EQUAL_STRING("0%", ui::formatBatteryPercent(0).c_str());
  TEST_ASSERT_EQUAL_STRING("30%", ui::formatBatteryPercent(30).c_str());
  TEST_ASSERT_EQUAL_STRING("87%", ui::formatBatteryPercent(87).c_str());
  TEST_ASSERT_EQUAL_STRING("100%", ui::formatBatteryPercent(100).c_str());
  TEST_ASSERT_EQUAL_STRING("--", ui::formatBatteryPercent(101).c_str());
}

void test_statusformat_low_battery_threshold(void) {
  TEST_ASSERT_FALSE(ui::batteryLevelIsLow(-1));
  TEST_ASSERT_TRUE(ui::batteryLevelIsLow(0));
  TEST_ASSERT_TRUE(ui::batteryLevelIsLow(30));
  TEST_ASSERT_FALSE(ui::batteryLevelIsLow(31));
  TEST_ASSERT_FALSE(ui::batteryLevelIsLow(100));
}

void test_pairing_passkey_format(void) {
  TEST_ASSERT_EQUAL_STRING("000123", ui::formatPairingPasskey(123).c_str());
  TEST_ASSERT_EQUAL_STRING("999999", ui::formatPairingPasskey(999999).c_str());
  TEST_ASSERT_EQUAL_STRING("000000", ui::formatPairingPasskey(1000000).c_str());
}

void test_fakeui_pairing_passkey_show_and_clear(void) {
  ui::FakeUi ui;
  TEST_ASSERT_FALSE(ui.passkeyVisible);
  ui.showPairingPasskey(424242);
  TEST_ASSERT_TRUE(ui.passkeyVisible);
  TEST_ASSERT_EQUAL_UINT32(424242, ui.lastPasskey);
  TEST_ASSERT_EQUAL_INT(1, ui.passkeyShows);
  ui.clearPairingPasskey();
  TEST_ASSERT_FALSE(ui.passkeyVisible);
  TEST_ASSERT_EQUAL_INT(1, ui.passkeyClears);
}

void test_statusformat_ble_state_labels(void) {
  TEST_ASSERT_EQUAL_STRING("advertising", ui::bleStateLabel(false));
  TEST_ASSERT_EQUAL_STRING("connected", ui::bleStateLabel(true));
}

void test_status_refresh_due_uses_its_own_interval(void) {
  TEST_ASSERT_FALSE(ui::statusRefreshDue(0, 0, 100));
  TEST_ASSERT_FALSE(ui::statusRefreshDue(99, 0, 100));
  TEST_ASSERT_TRUE(ui::statusRefreshDue(100, 0, 100));
  TEST_ASSERT_TRUE(ui::statusRefreshDue(250, 0, 100));
  TEST_ASSERT_FALSE(ui::statusRefreshDue(500, 500, 0));
}

void test_status_refresh_due_survives_millis_wrap(void) {
  const uint32_t last = 0xFFFFFFB0u;  // 80 ms before millis() wraps.
  TEST_ASSERT_FALSE(ui::statusRefreshDue(5u, last, 100));   // 85 ms elapsed
  TEST_ASSERT_TRUE(ui::statusRefreshDue(20u, last, 100));  // 100 ms elapsed
}

void test_battery_filter_adopts_first_valid_reading(void) {
  ui::BatteryLevelFilter f;
  TEST_ASSERT_TRUE(ui::batteryFilterUpdate(f, 87));
  TEST_ASSERT_EQUAL_INT(87, f.shown);
}

void test_battery_filter_ignores_single_percent_jitter(void) {
  ui::BatteryLevelFilter f;
  ui::batteryFilterUpdate(f, 87);
  for (int i = 0; i < 40; ++i) {
    TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, (i % 2 == 0) ? 88 : 87));
  }
  TEST_ASSERT_EQUAL_INT(87, f.shown);
}

void test_battery_filter_adopts_stable_value_after_interval(void) {
  TEST_ASSERT_EQUAL_UINT8(30, ui::kBatteryStableSamples);
  ui::BatteryLevelFilter f;
  ui::batteryFilterUpdate(f, 87);
  for (int i = 0; i < 29; ++i) {
    TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, 86));
  }
  TEST_ASSERT_TRUE(ui::batteryFilterUpdate(f, 86));
  TEST_ASSERT_EQUAL_INT(86, f.shown);
}

void test_battery_filter_resets_stability_when_reading_returns(void) {
  ui::BatteryLevelFilter f;
  ui::batteryFilterUpdate(f, 87);
  for (int i = 0; i < 29; ++i) { ui::batteryFilterUpdate(f, 86); }
  TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, 87));
  for (int i = 0; i < 29; ++i) {
    TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, 86));
  }
  TEST_ASSERT_TRUE(ui::batteryFilterUpdate(f, 86));
}

void test_battery_filter_adopts_large_jump_immediately(void) {
  TEST_ASSERT_EQUAL_INT(10, ui::kBatteryJumpPercent);
  ui::BatteryLevelFilter f;
  ui::batteryFilterUpdate(f, 87);
  TEST_ASSERT_TRUE(ui::batteryFilterUpdate(f, 97));
  TEST_ASSERT_TRUE(ui::batteryFilterUpdate(f, 10));
}

void test_battery_filter_small_change_waits_for_stability(void) {
  ui::BatteryLevelFilter f;
  ui::batteryFilterUpdate(f, 87);
  TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, 85));
  TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, 96));
  TEST_ASSERT_EQUAL_INT(87, f.shown);
}

void test_battery_filter_error_reading_needs_stability(void) {
  ui::BatteryLevelFilter f;
  ui::batteryFilterUpdate(f, 87);
  TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, -1));
  TEST_ASSERT_EQUAL_INT(87, f.shown);
  for (int i = 0; i < 28; ++i) { ui::batteryFilterUpdate(f, -1); }
  TEST_ASSERT_EQUAL_INT(87, f.shown);
  TEST_ASSERT_TRUE(ui::batteryFilterUpdate(f, -1));
  TEST_ASSERT_EQUAL_INT(-1, f.shown);
}

void test_battery_filter_stays_unknown_on_repeated_errors(void) {
  ui::BatteryLevelFilter f;
  for (int i = 0; i < 40; ++i) {
    TEST_ASSERT_FALSE(ui::batteryFilterUpdate(f, -1));
  }
  TEST_ASSERT_EQUAL_INT(-1, f.shown);
}

void test_fidoble_connected_is_const_bool_query(void) {
  TEST_ASSERT_TRUE(HasConstBoolConnected<fido_ble::FidoBle>::value);
}

void test_fidoble_radio_init_is_separate_from_gatt_start(void) {
  TEST_ASSERT_TRUE(HasInitRadio<fido_ble::FidoBle>::value);
}

void test_statusformat_wrap_text_by_width(void) {
  const auto measure = [](const std::string& part) {
    return static_cast<int>(part.size()) * 6;
  };
  const std::vector<std::string> lines =
      ui::wrapTextByWidth("www.example.com", 30, measure);
  TEST_ASSERT_EQUAL_size_t(3, lines.size());
  TEST_ASSERT_EQUAL_STRING("www.e", lines[0].c_str());
  TEST_ASSERT_EQUAL_STRING("xampl", lines[1].c_str());
  TEST_ASSERT_EQUAL_STRING("e.com", lines[2].c_str());
}

void test_fidoble_consume_cancel_request_is_bool(void) {
  TEST_ASSERT_TRUE(HasConsumeCancelRequest<fido_ble::FidoBle>::value);
}

void test_fidoble_fido_characteristics_require_mitm(void) {
  // ESP_GATT_PERM_READ_ENC_MITM (1 << 2) | ESP_GATT_PERM_WRITE_ENC_MITM
  // (1 << 6) as defined by the installed ESP32 core 2.0.x. A Just Works bond
  // must not be able to read or write any FIDO characteristic.
  TEST_ASSERT_EQUAL_UINT32((1u << 2) | (1u << 6),
                           fido_ble::kFidoGattPermissions);
}

void test_fidoble_pairing_requests_mitm_with_display(void) {
  TEST_ASSERT_EQUAL_UINT32(1, fido_ble::kFidoPairingEncryptionLevel);
  TEST_ASSERT_EQUAL_UINT8(0x0D, fido_ble::kFidoPairingAuthMode);
  TEST_ASSERT_EQUAL_UINT8(0x04, fido_ble::kFidoPairingAuthMode & 0x04);  // MITM
  TEST_ASSERT_EQUAL_UINT8(0x08, fido_ble::kFidoPairingAuthMode & 0x08);  // SC
  TEST_ASSERT_EQUAL_UINT8(0x01, fido_ble::kFidoPairingAuthMode & 0x01);  // bond
  // ESP_IO_CAP_OUT (DisplayOnly) is 0 in the pinned core 2.0.x.
  TEST_ASSERT_EQUAL_UINT8(0, fido_ble::kFidoPairingIoCapability);
}

void test_fidoble_pairing_requires_mitm(void) {
  TEST_ASSERT_TRUE(fido_ble::pairingBondUsable(true, 0x0D));
  TEST_ASSERT_FALSE(fido_ble::pairingBondUsable(true, 0x09));  // just-works
  TEST_ASSERT_FALSE(fido_ble::pairingBondUsable(true, 0x05));  // MITM, no SC
  TEST_ASSERT_FALSE(fido_ble::pairingBondUsable(false, 0x0D));
}

void test_fidoble_bond_cache_rechecks_until_bonded(void) {
  bool cached = false;
  bool found = false;
  int lookups = 0;
  const auto lookup = [&]() {
    ++lookups;
    return found;
  };
  TEST_ASSERT_FALSE(fido_ble::cachedBond(cached, lookup));
  TEST_ASSERT_EQUAL_INT(1, lookups);
  found = true;
  TEST_ASSERT_TRUE(fido_ble::cachedBond(cached, lookup));
  TEST_ASSERT_EQUAL_INT(2, lookups);
  found = false;
  TEST_ASSERT_TRUE(fido_ble::cachedBond(cached, lookup));
  TEST_ASSERT_EQUAL_INT(2, lookups);
  cached = false;
  TEST_ASSERT_FALSE(fido_ble::cachedBond(cached, lookup));
  TEST_ASSERT_EQUAL_INT(3, lookups);
}

void test_fidoble_fragment_size_from_mtu(void) {
  TEST_ASSERT_EQUAL_size_t(20, fido_ble::fragmentSizeForMtu(3));
  TEST_ASSERT_EQUAL_size_t(20, fido_ble::fragmentSizeForMtu(23));
  TEST_ASSERT_EQUAL_size_t(512, fido_ble::fragmentSizeForMtu(517));
  TEST_ASSERT_EQUAL_size_t(512, fido_ble::fragmentSizeForMtu(999));
}

void test_fidoble_queue_full_boundary(void) {
  TEST_ASSERT_EQUAL_size_t(4, fido_ble::kMaxQueuedRequests);
  TEST_ASSERT_FALSE(fido_ble::queueIsFull(3));
  TEST_ASSERT_TRUE(fido_ble::queueIsFull(4));
  TEST_ASSERT_TRUE(fido_ble::queueIsFull(5));
}

void test_fidoble_queue_stops_on_disconnect(void) {
  std::queue<int> pending;
  pending.push(1);
  pending.push(2);
  std::atomic<bool> disconnect{false};
  int handled = 0;
  const bool completed = fido_ble::drainRequests(
      pending, disconnect, [&](int) {
        ++handled;
        disconnect.store(true);
      });
  TEST_ASSERT_FALSE(completed);
  TEST_ASSERT_EQUAL_INT(1, handled);
  TEST_ASSERT_EQUAL_size_t(1, pending.size());
}

void test_fidoble_queued_payloads_are_wiped(void) {
  struct Request {
    util::Bytes payload;
  };

  util::Bytes secret = wipeTestKey(91);
  beginWipeProbe(spanOf(secret));
  {
    std::queue<Request> queue;
    Request r;
    r.payload = std::move(secret);
    queue.push(std::move(r));
    fido_ble::clearRequestPayloads(queue);
    TEST_ASSERT_TRUE(queue.empty());
  }
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());

  util::Bytes drainedSecret = wipeTestKey(92);
  beginWipeProbe(spanOf(drainedSecret));
  {
    std::queue<Request> drained;
    Request r;
    r.payload = std::move(drainedSecret);
    drained.push(std::move(r));
    std::atomic<bool> disconnect{false};
    TEST_ASSERT_TRUE(fido_ble::drainRequests(
        drained, disconnect,
        [](Request& request) { fido_ble::clearRequestPayload(request); }));
  }
  TEST_ASSERT_EQUAL_size_t(0, endWipeProbe());
}

void test_ctap_is_cancel_request_both_encodings(void) {
  const util::Bytes prefixed = {0x03, 0xA0};
  TEST_ASSERT_TRUE(ctap::isCancelRequest(spanOf(prefixed)));
  const util::Bytes standard = requestWithCommand(0x03, {0xA0});
  TEST_ASSERT_TRUE(ctap::isCancelRequest(spanOf(standard)));
  const util::Bytes makeCredential = {0x01, 0xA0};
  TEST_ASSERT_FALSE(ctap::isCancelRequest(spanOf(makeCredential)));
  const util::Bytes notAMap = {0x03, 0x01};
  TEST_ASSERT_FALSE(ctap::isCancelRequest(spanOf(notAMap)));
  const util::Bytes empty;
  TEST_ASSERT_FALSE(ctap::isCancelRequest(spanOf(empty)));
}

void test_ctap_is_cancel_request_bare_three(void) {
  const util::Bytes bare = {0x03};
  TEST_ASSERT_TRUE(ctap::isCancelRequest(spanOf(bare)));
}

void test_ctap_is_cancel_request_reordered_map(void) {
  // {2: {}, 1: 3} -- CBOR map key order is not significant.
  const util::Bytes reordered = {0xA2, 0x02, 0xA0, 0x01, 0x03};
  TEST_ASSERT_TRUE(ctap::isCancelRequest(spanOf(reordered)));
}

void test_cancelflag_consume_clears_pending_request(void) {
  util::CancelFlag flag;
  TEST_ASSERT_FALSE(flag.pending());
  flag.request();
  TEST_ASSERT_TRUE(flag.pending());
  TEST_ASSERT_TRUE(flag.consume());
  TEST_ASSERT_FALSE(flag.pending());
  TEST_ASSERT_FALSE(flag.consume());
  flag.request();
  flag.clear();
  TEST_ASSERT_FALSE(flag.pending());
}

void test_statusformat_fit_card_lines_budget(void) {
  const auto measure = [](const std::string& part) {
    return static_cast<int>(part.size()) * 6;
  };
  std::vector<std::string> wrapped;
  const auto addBlock = [&](const std::string& block) {
    const std::vector<std::string> lines =
        ui::wrapTextByWidth(block, 226, measure);
    wrapped.insert(wrapped.end(), lines.begin(), lines.end());
    wrapped.push_back("");
  };
  addBlock("Authenticate");
  addBlock(std::string(253, 'a'));
  addBlock("User: " + std::string(100, 'u'));
  wrapped.pop_back();
  const std::vector<std::string> fitted =
      ui::fitCardLines(wrapped, 10, 226, measure);
  TEST_ASSERT_EQUAL_size_t(10, fitted.size());
  TEST_ASSERT_EQUAL_STRING("Authenticate", fitted[0].c_str());
  TEST_ASSERT_EQUAL_STRING(std::string(37, 'a').c_str(), fitted[1].c_str());
  for (size_t i = 0; i < fitted.size(); ++i) {
    TEST_ASSERT_TRUE(measure(fitted[i]) <= 226);
  }
  TEST_ASSERT_TRUE(fitted.back().size() >= 3);
  TEST_ASSERT_EQUAL_STRING(
      "...", fitted.back().substr(fitted.back().size() - 3).c_str());

  const std::vector<std::string> small = ui::fitCardLines({"a", "b", ""}, 10,
                                                           226, measure);
  TEST_ASSERT_EQUAL_size_t(3, small.size());
}

void test_idle_footer_has_settings_hint(void) {
  const std::vector<std::string> lines = ui::idleFooterLines();
  TEST_ASSERT_EQUAL_size_t(2, lines.size());
  TEST_ASSERT_EQUAL_STRING("A hold=Settings", lines[0].c_str());
  TEST_ASSERT_EQUAL_STRING("C hold=Power off", lines[1].c_str());
}

void test_statusformat_card_rect_both_orientations(void) {
  const ui::StatusCardRect landscape = ui::statusCardRect(240, 135);
  TEST_ASSERT_EQUAL_INT(3, landscape.x);
  TEST_ASSERT_EQUAL_INT(21, landscape.y);
  TEST_ASSERT_EQUAL_INT(234, landscape.width);
  TEST_ASSERT_EQUAL_INT(92, landscape.height);
  TEST_ASSERT_TRUE(landscape.y + landscape.height <= 135 - 22);

  const ui::StatusCardRect portrait = ui::statusCardRect(135, 240);
  TEST_ASSERT_EQUAL_INT(3, portrait.x);
  TEST_ASSERT_EQUAL_INT(21, portrait.y);
  TEST_ASSERT_EQUAL_INT(129, portrait.width);
  TEST_ASSERT_EQUAL_INT(197, portrait.height);
  TEST_ASSERT_TRUE(portrait.y + portrait.height <= 240 - 22);
}

void test_settings_orientation_rotation_mapping(void) {
  TEST_ASSERT_EQUAL_UINT8(
      0, settings::rotationFor(settings::Orientation::Portrait));
  TEST_ASSERT_EQUAL_UINT8(
      1, settings::rotationFor(settings::Orientation::LandscapeA));
  TEST_ASSERT_EQUAL_UINT8(
      3, settings::rotationFor(settings::Orientation::LandscapeB));
}

void test_settings_store_roundtrip_and_invalid_values(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore store(backend);
  TEST_ASSERT_TRUE(store.load() == settings::kDefaultOrientation);
  TEST_ASSERT_FALSE(store.enabled());

  store.enable(true);
  TEST_ASSERT_TRUE(store.load() == settings::Orientation::LandscapeA);
  TEST_ASSERT_TRUE(store.save(settings::Orientation::LandscapeB));
  TEST_ASSERT_TRUE(store.load() == settings::Orientation::LandscapeB);

  const util::Bytes corrupt{0x09};
  TEST_ASSERT_TRUE(backend.write("uirot", spanOf(corrupt)));
  TEST_ASSERT_TRUE(store.load() == settings::Orientation::LandscapeA);
}

void test_settings_store_sound_defaults_on_and_roundtrip(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore store(backend);
  TEST_ASSERT_TRUE(store.soundEnabled());
  TEST_ASSERT_FALSE(store.saveSoundEnabled(false));

  store.enable(true);
  TEST_ASSERT_TRUE(store.soundEnabled());
  TEST_ASSERT_TRUE(store.saveSoundEnabled(false));
  util::Bytes raw;
  TEST_ASSERT_TRUE(backend.read("snd", raw));
  TEST_ASSERT_EQUAL_size_t(1, raw.size());
  TEST_ASSERT_EQUAL_UINT8(0, raw[0]);
  TEST_ASSERT_FALSE(store.soundEnabled());

  TEST_ASSERT_TRUE(store.saveSoundEnabled(true));
  TEST_ASSERT_TRUE(store.soundEnabled());
  const util::Bytes corrupt{0x42};
  TEST_ASSERT_TRUE(backend.write("snd", spanOf(corrupt)));
  TEST_ASSERT_TRUE(store.soundEnabled());
}

void test_settings_store_ble_bond_migration_flag(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore store(backend);
  TEST_ASSERT_FALSE(store.bleBondsMigrated());
  TEST_ASSERT_FALSE(store.saveBleBondsMigrated(true));

  store.enable(true);
  TEST_ASSERT_FALSE(store.bleBondsMigrated());
  TEST_ASSERT_TRUE(store.saveBleBondsMigrated(true));
  TEST_ASSERT_TRUE(store.bleBondsMigrated());

  const util::Bytes corrupt{0x02};
  TEST_ASSERT_TRUE(backend.write("blemig", spanOf(corrupt)));
  TEST_ASSERT_FALSE(store.bleBondsMigrated());
}

void test_boot_logo_landscape_layout_matches_mockup(void) {
  const auto layout = ui::boot::layoutFor(240, 135);
  TEST_ASSERT_EQUAL_INT(86, layout.shield[0].x);
  TEST_ASSERT_EQUAL_INT(12, layout.shield[0].y);
  TEST_ASSERT_EQUAL_INT(139, layout.shield[1].x);
  TEST_ASSERT_EQUAL_INT(134, layout.shield[2].x);
  TEST_ASSERT_EQUAL_INT(104, layout.shield[3].y);
  TEST_ASSERT_EQUAL_INT(33, layout.shield[5].x);
  TEST_ASSERT_EQUAL_INT(58, layout.ears[0].x);
  TEST_ASSERT_EQUAL_INT(12, layout.ears[0].width);
  TEST_ASSERT_EQUAL_INT(56, layout.head.width);
  TEST_ASSERT_EQUAL_INT(36, layout.head.height);
  TEST_ASSERT_EQUAL_INT(78, layout.nose.x);
  TEST_ASSERT_EQUAL_INT(62, layout.nose.y);
  TEST_ASSERT_EQUAL_INT(86, layout.keyRoot.x);
  TEST_ASSERT_EQUAL_INT(119, layout.keyTipY);
  TEST_ASSERT_EQUAL_INT(112, layout.keyToothY);
  TEST_ASSERT_EQUAL_INT(96, layout.keyToothEndX);
  TEST_ASSERT_EQUAL_INT(188, layout.name.centerX);
  TEST_ASSERT_EQUAL_INT(74, layout.name.y);
  TEST_ASSERT_EQUAL_INT(188, layout.caption.centerX);
  TEST_ASSERT_EQUAL_INT(90, layout.caption.y);
}

void test_boot_logo_portrait_layout_matches_mockup(void) {
  const auto layout = ui::boot::layoutFor(135, 240);
  TEST_ASSERT_EQUAL_INT(67, layout.shield[0].x);
  TEST_ASSERT_EQUAL_INT(28, layout.shield[0].y);
  TEST_ASSERT_EQUAL_INT(119, layout.shield[1].x);
  TEST_ASSERT_EQUAL_INT(15, layout.shield[5].x);
  TEST_ASSERT_EQUAL_INT(39, layout.ears[0].x);
  TEST_ASSERT_EQUAL_INT(47, layout.ears[0].y);
  TEST_ASSERT_EQUAL_INT(39, layout.head.x);
  TEST_ASSERT_EQUAL_INT(59, layout.head.y);
  TEST_ASSERT_EQUAL_INT(59, layout.nose.x);
  TEST_ASSERT_EQUAL_INT(81, layout.nose.y);
  TEST_ASSERT_EQUAL_INT(67, layout.keyRoot.x);
  TEST_ASSERT_EQUAL_INT(126, layout.keyRoot.y);
  TEST_ASSERT_EQUAL_INT(146, layout.keyTipY);
  TEST_ASSERT_EQUAL_INT(138, layout.keyToothY);
  TEST_ASSERT_EQUAL_INT(77, layout.keyToothEndX);
  TEST_ASSERT_EQUAL_INT(67, layout.name.centerX);
  TEST_ASSERT_EQUAL_INT(180, layout.name.y);
  TEST_ASSERT_EQUAL_INT(67, layout.caption.centerX);
  TEST_ASSERT_EQUAL_INT(198, layout.caption.y);
}

void test_boot_logo_face_fits_shield_and_nose_inside_head(void) {
  for (const auto& layout : {ui::boot::layoutFor(240, 135),
                             ui::boot::layoutFor(135, 240)}) {
    TEST_ASSERT_TRUE(layout.dogBox.x - layout.shieldBox.x >= 8);
    TEST_ASSERT_TRUE(layout.shieldBox.x + layout.shieldBox.width -
                         (layout.dogBox.x + layout.dogBox.width) >= 8);
    TEST_ASSERT_TRUE(layout.dogBox.y - layout.shieldBox.y >= 8);
    TEST_ASSERT_TRUE(layout.shieldBox.y + layout.shieldBox.height -
                         (layout.dogBox.y + layout.dogBox.height) >= 8);
    TEST_ASSERT_TRUE(layout.nose.x >= layout.head.x);
    TEST_ASSERT_TRUE(layout.nose.x + layout.nose.width <=
                     layout.head.x + layout.head.width);
    TEST_ASSERT_TRUE(layout.nose.y >= layout.head.y);
    TEST_ASSERT_TRUE(layout.nose.y + layout.nose.height <=
                     layout.head.y + layout.head.height);
  }
}

void test_boot_logo_landscape_text_clears_shield(void) {
  const auto wide = ui::boot::layoutFor(240, 135);
  // Font0 is 6 px per character: "m5fido" = 36, "SECURE KEY" = 60.
  TEST_ASSERT_TRUE(wide.caption.centerX - 30 -
                       (wide.shieldBox.x + wide.shieldBox.width) >= 10);
  TEST_ASSERT_TRUE(wide.name.centerX - 18 -
                       (wide.shieldBox.x + wide.shieldBox.width) >= 10);
  const auto tall = ui::boot::layoutFor(135, 240);
  TEST_ASSERT_TRUE(tall.caption.centerX - 30 >= 0);
  TEST_ASSERT_TRUE(tall.name.centerX - 18 >= 0);
  TEST_ASSERT_TRUE(tall.caption.centerX + 30 <= 135);
  TEST_ASSERT_TRUE(tall.name.centerX + 18 <= 135);
}

void test_boot_logo_layout_selects_by_axes(void) {
  const auto wide = ui::boot::layoutFor(240, 135);
  const auto tall = ui::boot::layoutFor(135, 240);
  TEST_ASSERT_EQUAL_INT(86, wide.shield[0].x);
  TEST_ASSERT_EQUAL_INT(188, wide.caption.centerX);
  TEST_ASSERT_EQUAL_INT(67, tall.shield[0].x);
  TEST_ASSERT_EQUAL_INT(67, tall.caption.centerX);
}

void test_scroll_marker_placement_clears_pinned_footer(void) {
  const auto font0Width = [](const std::string& text) {
    return static_cast<int>(text.size()) * 6;
  };
  const ui::ScrollMarkerPlacement portrait =
      ui::scrollMarkerPlacement(135, 240, "^v", font0Width);
  TEST_ASSERT_EQUAL_INT(119, portrait.x);
  TEST_ASSERT_EQUAL_INT(232, portrait.y);
  // "C hold=Power off" is 16 chars from x=4, so it ends at x=99; leave a gap.
  TEST_ASSERT_TRUE(portrait.x >= 104);

  const ui::ScrollMarkerPlacement landscape =
      ui::scrollMarkerPlacement(240, 135, "^v", font0Width);
  TEST_ASSERT_EQUAL_INT(224, landscape.x);
  TEST_ASSERT_EQUAL_INT(127, landscape.y);
}

void test_scroll_markers_reflect_window_flags(void) {
  TEST_ASSERT_EQUAL_STRING("", ui::scrollMarkers(false, false).c_str());
  TEST_ASSERT_EQUAL_STRING("^", ui::scrollMarkers(true, false).c_str());
  TEST_ASSERT_EQUAL_STRING("v", ui::scrollMarkers(false, true).c_str());
  TEST_ASSERT_EQUAL_STRING("^v", ui::scrollMarkers(true, true).c_str());
}

void test_settings_menu_root_navigation(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  TEST_ASSERT_FALSE(menu.active());

  menu.open();
  TEST_ASSERT_TRUE(menu.active());
  TEST_ASSERT_EQUAL_STRING("Settings", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_size_t(0, menu.view().selected);
  menu.next();
  TEST_ASSERT_EQUAL_size_t(1, menu.view().selected);
  menu.next();
  TEST_ASSERT_EQUAL_size_t(2, menu.view().selected);
  menu.previous();
  TEST_ASSERT_EQUAL_size_t(1, menu.view().selected);
  menu.previous();
  TEST_ASSERT_EQUAL_size_t(0, menu.view().selected);
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Orientation", menu.view().title.c_str());
  // Landscape A is preselected, so C steps back to Portrait before exiting.
  menu.previous();
  TEST_ASSERT_EQUAL_STRING("Orientation", menu.view().title.c_str());
  menu.previous();
  TEST_ASSERT_EQUAL_STRING("Settings", menu.view().title.c_str());
  menu.previous();
  TEST_ASSERT_FALSE(menu.active());
}

void test_settings_menu_sound_toggle(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);

  menu.open();
  TEST_ASSERT_EQUAL_size_t(3, menu.view().items.size());
  TEST_ASSERT_EQUAL_STRING("Sound: On", menu.view().items[1].c_str());
  menu.next();
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Sound", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_STRING("On", menu.view().items[0].c_str());
  TEST_ASSERT_EQUAL_STRING("Off", menu.view().items[1].c_str());
  TEST_ASSERT_EQUAL_size_t(0, menu.view().selected);

  menu.next();
  menu.activate();
  TEST_ASSERT_FALSE(settings.soundEnabled());
  TEST_ASSERT_EQUAL_STRING("Settings", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_STRING("Saved", menu.view().notice.c_str());
  TEST_ASSERT_EQUAL_STRING("Sound: Off", menu.view().items[1].c_str());

  settings::SettingsMenu reopened;
  reopened.attach(settings, accounts);
  reopened.open();
  reopened.next();
  reopened.activate();
  TEST_ASSERT_EQUAL_size_t(1, reopened.view().selected);
  reopened.previous();  // "On" — индекс 0.
  reopened.activate();
  TEST_ASSERT_TRUE(settings.soundEnabled());
  TEST_ASSERT_EQUAL_STRING("Saved", reopened.view().notice.c_str());
}

void test_settings_menu_orientation_saves_and_applies(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.open();
  menu.activate();
  menu.next();
  menu.next();
  TEST_ASSERT_EQUAL_size_t(2, menu.view().selected);
  menu.activate();
  TEST_ASSERT_TRUE(settings.load() == settings::Orientation::LandscapeB);
  TEST_ASSERT_EQUAL_STRING("Settings", menu.view().title.c_str());
  TEST_ASSERT_TRUE(menu.view().orientation == settings::Orientation::LandscapeB);
  TEST_ASSERT_EQUAL_STRING("Saved", menu.view().notice.c_str());
}

void test_settings_menu_accounts_window_and_delete_one(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  for (uint32_t i = 0; i < 6; ++i) {
    settings::AccountEntry entry;
    entry.slot = i;
    entry.rpId = "site" + std::to_string(i) + ".example";
    entry.userName = "user" + std::to_string(i);
    accounts.entries.push_back(entry);
  }
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.tick(0);
  menu.open();
  menu.next();
  menu.next();
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(1, accounts.listCalls);

  for (int i = 0; i < 6; ++i) {
    menu.next();
  }
  TEST_ASSERT_EQUAL_size_t(3, menu.view().windowStart);
  TEST_ASSERT_EQUAL_size_t(3, menu.view().selected);
  TEST_ASSERT_EQUAL_size_t(4, menu.view().items.size());
  TEST_ASSERT_TRUE(menu.view().moreAbove);
  TEST_ASSERT_FALSE(menu.view().moreBelow);
  TEST_ASSERT_EQUAL_STRING("Delete stored accounts only",
                           menu.view().items[menu.view().selected].c_str());

  for (int i = 0; i < 6; ++i) {
    menu.previous();
  }
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Delete account?", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(0, accounts.eraseCalls);
  menu.next();  // B cancels the destructive confirmation.
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(0, accounts.eraseCalls);

  menu.activate();
  menu.activate();
  TEST_ASSERT_EQUAL_INT(1, accounts.eraseCalls);
  TEST_ASSERT_EQUAL_UINT32(0, accounts.erasedSlot);
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_STRING("Deleted", menu.view().notice.c_str());
  menu.tick(1500);
  TEST_ASSERT_EQUAL_STRING("", menu.view().notice.c_str());
}

void test_settings_menu_notice_survives_millis_wrap(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.tick(0xFFFFFF00);
  menu.open();
  menu.next();
  menu.activate();
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Saved", menu.view().notice.c_str());
  menu.tick(0xFFFFFF80);
  TEST_ASSERT_EQUAL_STRING("Saved", menu.view().notice.c_str());
  menu.tick(0x000004DD);
  TEST_ASSERT_EQUAL_STRING("", menu.view().notice.c_str());
}

void test_settings_menu_accounts_25_window_boundaries(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  for (uint32_t i = 0; i < 25; ++i) {
    settings::AccountEntry entry;
    entry.slot = i;
    entry.rpId = "site" + std::to_string(i) + ".example";
    entry.userName = "user" + std::to_string(i);
    accounts.entries.push_back(entry);
  }
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.tick(0);
  menu.open();
  menu.next();
  menu.next();
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  for (int i = 0; i < 25; ++i) {
    menu.next();
  }
  TEST_ASSERT_EQUAL_size_t(22, menu.view().windowStart);
  TEST_ASSERT_EQUAL_size_t(3, menu.view().selected);
  TEST_ASSERT_EQUAL_size_t(4, menu.view().items.size());
  TEST_ASSERT_TRUE(menu.view().moreAbove);
  TEST_ASSERT_FALSE(menu.view().moreBelow);
  for (int i = 0; i < 25; ++i) {
    menu.previous();
  }
  TEST_ASSERT_EQUAL_size_t(0, menu.view().windowStart);
  TEST_ASSERT_EQUAL_size_t(0, menu.view().selected);
  TEST_ASSERT_FALSE(menu.view().moreAbove);
  TEST_ASSERT_TRUE(menu.view().moreBelow);
}

void test_settings_menu_delete_all_requires_confirmation(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::AccountEntry entry;
  entry.slot = 4;
  entry.rpId = "a.example";
  entry.userName = "alice";
  accounts.entries.push_back(entry);
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.open();
  menu.next();
  menu.next();
  menu.activate();
  menu.next();  // The delete row follows the single account.
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Delete stored accounts only?",
                           menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(0, accounts.eraseAllCalls);
  menu.activate();
  TEST_ASSERT_EQUAL_INT(1, accounts.eraseAllCalls);
  TEST_ASSERT_EQUAL_STRING("Deleted", menu.view().notice.c_str());
}

void test_credential_account_manager_maps_store_records(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes key = patternedBytes(32, 24, 1);
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      key, store.makeCredentialId(spanOf(key)), "a.example", "alice")));
  settings::CredentialAccountManager manager(store);

  std::vector<settings::AccountEntry> entries;
  TEST_ASSERT_TRUE(manager.list(entries));
  TEST_ASSERT_EQUAL_size_t(1, entries.size());
  TEST_ASSERT_EQUAL_UINT32(0, entries[0].slot);
  TEST_ASSERT_EQUAL_STRING("a.example", entries[0].rpId.c_str());
  TEST_ASSERT_EQUAL_STRING("alice", entries[0].userName.c_str());
  TEST_ASSERT_TRUE(manager.erase(0));
  TEST_ASSERT_TRUE(manager.eraseAll());

  std::vector<storage::CredentialSummary> remaining;
  TEST_ASSERT_TRUE(store.listCredentials(remaining));
  TEST_ASSERT_EQUAL_size_t(0, remaining.size());
}

void test_menu_view_scalars_are_default_initialized(void) {
  alignas(settings::MenuView) unsigned char storage[sizeof(settings::MenuView)];
  std::memset(storage, 0xAA, sizeof(storage));
  settings::MenuView* view = new (storage) settings::MenuView;
  TEST_ASSERT_EQUAL_size_t(0, view->selected);
  TEST_ASSERT_EQUAL_size_t(0, view->windowStart);
  TEST_ASSERT_FALSE(view->moreAbove);
  TEST_ASSERT_FALSE(view->moreBelow);
  TEST_ASSERT_TRUE(view->orientation == settings::kDefaultOrientation);
  view->~MenuView();
}

void test_settings_menu_view_flags_in_all_states(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.tick(0);
  menu.open();
  TEST_ASSERT_EQUAL_size_t(0, menu.view().windowStart);
  TEST_ASSERT_FALSE(menu.view().moreAbove);
  TEST_ASSERT_FALSE(menu.view().moreBelow);
  menu.activate();
  TEST_ASSERT_EQUAL_size_t(0, menu.view().windowStart);
  TEST_ASSERT_FALSE(menu.view().moreAbove);
  TEST_ASSERT_FALSE(menu.view().moreBelow);
  menu.previous();
  menu.previous();
  menu.next();
  menu.next();
  menu.activate();
  TEST_ASSERT_EQUAL_size_t(0, menu.view().windowStart);
  TEST_ASSERT_FALSE(menu.view().moreAbove);
  TEST_ASSERT_FALSE(menu.view().moreBelow);
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Delete stored accounts only?",
                           menu.view().title.c_str());
  TEST_ASSERT_EQUAL_size_t(0, menu.view().windowStart);
  TEST_ASSERT_FALSE(menu.view().moreAbove);
  TEST_ASSERT_FALSE(menu.view().moreBelow);
}

void test_settings_menu_orientation_preselects_current(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  TEST_ASSERT_TRUE(settings.save(settings::Orientation::LandscapeB));
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.open();
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Orientation", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_size_t(2, menu.view().selected);
}

void test_settings_menu_list_failure_keeps_entries_and_notices(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::AccountEntry entry;
  entry.slot = 7;
  entry.rpId = "a.example";
  entry.userName = "alice";
  accounts.entries.push_back(entry);
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.open();
  menu.next();
  menu.next();
  menu.activate();
  TEST_ASSERT_EQUAL_INT(1, accounts.listCalls);
  menu.previous();  // Back to Root; the snapshot must survive navigation.
  accounts.listOk = false;
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(2, accounts.listCalls);
  TEST_ASSERT_EQUAL_STRING("List failed", menu.view().notice.c_str());
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Delete account?", menu.view().title.c_str());
  menu.activate();
  TEST_ASSERT_EQUAL_UINT32(7, accounts.erasedSlot);
}

void test_settings_menu_confirm_all_needs_fresh_list(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::AccountEntry entry;
  entry.slot = 4;
  entry.rpId = "a.example";
  entry.userName = "alice";
  accounts.entries.push_back(entry);
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);

  menu.open();
  accounts.listOk = false;
  menu.next();
  menu.next();
  menu.activate();  // Accounts, but the list failed.
  TEST_ASSERT_EQUAL_STRING("List failed", menu.view().notice.c_str());
  menu.activate();  // Only the delete-all row remains after the failed list.
  TEST_ASSERT_EQUAL_STRING("Delete stored accounts only?",
                           menu.view().title.c_str());
  menu.activate();
  TEST_ASSERT_EQUAL_INT(0, accounts.eraseAllCalls);
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_STRING("List failed", menu.view().notice.c_str());

  // A later successful refresh in the same session re-enables the gate.
  menu.previous();  // Back to Root; the failed list left only the delete row.
  accounts.listOk = true;
  menu.activate();  // Accounts, list succeeds now.
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_STRING("", menu.view().notice.c_str());
  menu.next();
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Delete stored accounts only?",
                           menu.view().title.c_str());
  menu.activate();
  TEST_ASSERT_EQUAL_INT(1, accounts.eraseAllCalls);
  TEST_ASSERT_EQUAL_STRING("Deleted", menu.view().notice.c_str());

  // Reopening resets the gate: a stale success must not authorize erasure.
  menu.close();
  accounts.listOk = false;
  menu.open();
  menu.next();
  menu.next();
  menu.activate();
  menu.activate();
  menu.activate();
  TEST_ASSERT_EQUAL_INT(1, accounts.eraseAllCalls);
  TEST_ASSERT_EQUAL_STRING("List failed", menu.view().notice.c_str());
}

void test_settings_hold_gate_blocks_hold_started_in_ctap(void) {
  TEST_ASSERT_FALSE(ui::settingsHoldAllowed(true, true, false, true, true));
  TEST_ASSERT_FALSE(ui::settingsHoldAllowed(true, true, false, true, false));
  TEST_ASSERT_FALSE(ui::settingsHoldAllowed(false, true, false, false, true));
  TEST_ASSERT_FALSE(ui::settingsHoldAllowed(true, false, false, false, true));
  TEST_ASSERT_FALSE(ui::settingsHoldAllowed(true, true, true, false, true));
  TEST_ASSERT_TRUE(ui::settingsHoldAllowed(true, true, false, false, true));
}

void test_prompt_cue_gate_one_cue_per_ceremony(void) {
  ui::PromptCueGate gate;
  TEST_ASSERT_TRUE(gate.claim());   // selectAccount.
  TEST_ASSERT_FALSE(gate.claim());  // confirmAuthentication аккаунта 1.
  TEST_ASSERT_FALSE(gate.claim());  // confirmAuthentication аккаунта 2.
  gate.reset();                     // IdleGuard -> showIdle().
  TEST_ASSERT_TRUE(gate.claim());
  gate.reset();
  gate.reset();
  TEST_ASSERT_TRUE(gate.claim());
}

void test_menu_row_clipping_to_width(void) {
  const auto width = [](const std::string& text) {
    return static_cast<int>(text.size()) * 10;
  };
  TEST_ASSERT_EQUAL_STRING("abcdef",
                           ui::clipLineToWidth("abcdef", 100, width).c_str());
  TEST_ASSERT_EQUAL_STRING("ab...",
                           ui::clipLineToWidth("abcdefgh", 50, width).c_str());
}

void test_idle_body_has_no_ble_status_duplicate(void) {
  const std::vector<std::string> lines = ui::idleBodyLines();
  TEST_ASSERT_EQUAL_size_t(1, lines.size());
  TEST_ASSERT_EQUAL_STRING("Waiting for a client...", lines[0].c_str());
}

void test_statusformat_status_bar_update_stays_above_prompt_card(void) {
  const ui::StatusBarRect bar = ui::statusBarRect(240);
  TEST_ASSERT_EQUAL_INT(0, bar.x);
  TEST_ASSERT_EQUAL_INT(0, bar.y);
  TEST_ASSERT_EQUAL_INT(240, bar.width);
  TEST_ASSERT_EQUAL_INT(18, bar.height);
  TEST_ASSERT_TRUE(bar.y + bar.height <= ui::statusCardRect(240, 135).y);
  TEST_ASSERT_TRUE(bar.y + bar.height <= ui::statusCardRect(135, 240).y);
}

void test_statusformat_footer_update_starts_at_card_bottom(void) {
  const ui::FooterRect landscape = ui::footerRect(240, 135);
  TEST_ASSERT_EQUAL_INT(0, landscape.x);
  TEST_ASSERT_EQUAL_INT(113, landscape.y);
  TEST_ASSERT_EQUAL_INT(240, landscape.width);
  TEST_ASSERT_EQUAL_INT(22, landscape.height);
  const ui::StatusCardRect landscapeCard = ui::statusCardRect(240, 135);
  TEST_ASSERT_EQUAL_INT(landscapeCard.y + landscapeCard.height, landscape.y);
  TEST_ASSERT_EQUAL_INT(135, landscape.y + landscape.height);

  const ui::FooterRect portrait = ui::footerRect(135, 240);
  TEST_ASSERT_EQUAL_INT(0, portrait.x);
  TEST_ASSERT_EQUAL_INT(218, portrait.y);
  TEST_ASSERT_EQUAL_INT(135, portrait.width);
  TEST_ASSERT_EQUAL_INT(22, portrait.height);
  const ui::StatusCardRect portraitCard = ui::statusCardRect(135, 240);
  TEST_ASSERT_EQUAL_INT(portraitCard.y + portraitCard.height, portrait.y);
  TEST_ASSERT_EQUAL_INT(240, portrait.y + portrait.height);
}

void test_cancel_flag_survives_concurrent_ble_callbacks(void) {
  util::CancelFlag flag;
  std::thread producer([&flag] {
    for (int i = 0; i < 10000; ++i) flag.request();
  });
  std::thread consumer([&flag] {
    for (int i = 0; i < 10000; ++i) flag.consume();
  });
  producer.join();
  consumer.join();
  flag.request();
  TEST_ASSERT_TRUE(flag.consume());
  TEST_ASSERT_FALSE(flag.pending());
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_harness_alive);
  RUN_TEST(test_secure_clear_zeroizes_bytes);
  RUN_TEST(test_constant_time_equal_compares_content_and_size);
  RUN_TEST(test_cbor_unsigned_boundaries);
  RUN_TEST(test_cbor_negative_boundaries);
  RUN_TEST(test_cbor_bytes_and_text);
  RUN_TEST(test_cbor_nested_map);
  RUN_TEST(test_cbor_rejects_duplicate_map_keys);
  RUN_TEST(test_cbor_rejects_malformed);
  RUN_TEST(test_cbor_writer_overflow);
  RUN_TEST(test_cbor_bool_and_null);
  RUN_TEST(test_frame_single_init);
  RUN_TEST(test_keepalive_is_framed_as_ctap_ble_message);
  RUN_TEST(test_keepalive_processing_is_framed);
  RUN_TEST(test_frame_multi_fragment);
  RUN_TEST(test_frame_seq_wrap);
  RUN_TEST(test_frame_reject_oversize);
  RUN_TEST(test_frame_reject_bad_continuation);
  RUN_TEST(test_frame_split_roundtrip);
  RUN_TEST(test_crypto_fake_contract);
  RUN_TEST(test_credential_id_roundtrip);
  RUN_TEST(test_credential_id_tamper);
  RUN_TEST(test_save_load_resident);
  RUN_TEST(test_credentialstore_private_key_copies_are_wiped);
  RUN_TEST(test_getassertion_key_copies_are_wiped);
  RUN_TEST(test_credentialstore_list_and_erase_compacts);
  RUN_TEST(test_credentialstore_delete_recovery_replays_before_move);
  RUN_TEST(test_nvs_alias_and_empty_value_rules);
  RUN_TEST(test_store_failed_count_read_does_not_overwrite_credentials);
  RUN_TEST(test_credentialstore_rejects_oversized_count_without_touching_slots);
  RUN_TEST(test_credentialstore_rejects_short_count_value);
  RUN_TEST(test_credentialstore_save_fails_closed_when_count_missing);
  RUN_TEST(test_credentialstore_save_uses_next_free_slot);
  RUN_TEST(test_credentialstore_erase_one_survives_write_failure);
  RUN_TEST(test_credentialstore_erase_one_failed_erase_hides_orphan);
  RUN_TEST(test_credentialstore_erase_all_preserves_pin_and_secret);
  RUN_TEST(test_credentialstore_erase_all_clears_slots_with_corrupt_count);
  RUN_TEST(test_credentialstore_erase_all_ignores_count_read_failure);
  RUN_TEST(test_credentialstore_erase_all_reports_count_write_failure);
  RUN_TEST(test_credentialstore_erase_all_stops_on_slot_failure);
  RUN_TEST(test_credentialstore_list_skips_corrupt_record);
  RUN_TEST(test_find_by_rp_id);
  RUN_TEST(test_credentialstore_pin_hash_copies_are_wiped);
  RUN_TEST(test_pin_retry_lock);
  RUN_TEST(test_factory_reset_clears_all);
  RUN_TEST(test_credential_id_rp_binding);
  RUN_TEST(test_pin_persist_failure_fails_closed);
  RUN_TEST(test_short_pin_state_locks_device);
  RUN_TEST(test_dev_secret_length_rejected);
  RUN_TEST(test_dispatch_getinfo_bare_command);
  RUN_TEST(test_getinfo_uv_option_is_false);
  RUN_TEST(test_dispatch_command_prefix_clientpin);
  RUN_TEST(test_dispatch_makecredential_windows_pin_key_order);
  RUN_TEST(test_dispatch_getinfo);
  RUN_TEST(test_dispatch_selection);
  RUN_TEST(test_dispatch_unknown_command);
  RUN_TEST(test_dispatch_invalid_cbor);
  RUN_TEST(test_dispatch_missing_parameter);
  RUN_TEST(test_dispatch_makecredential_requires_entity_ids);
  RUN_TEST(test_dispatch_rejects_malformed_algorithms);
  RUN_TEST(test_dispatch_rejects_oversized_user_id);
  RUN_TEST(test_dispatch_rejects_oversized_user_name);
  RUN_TEST(test_dispatch_rejects_oversized_user_display_name);
  RUN_TEST(test_dispatch_rejects_oversized_credential_list);
  RUN_TEST(test_dispatch_rejects_oversized_credential_id_in_list);
  RUN_TEST(test_dispatch_rejects_deep_key_agreement);
  RUN_TEST(test_makecredential_resident);
  RUN_TEST(test_makecredential_unverified_param_without_pin_is_rejected);
  RUN_TEST(test_makecredential_uv_without_pin_is_rejected);
  RUN_TEST(test_makecredential_always_resident);
  RUN_TEST(test_makecredential_exclude_list);
  RUN_TEST(test_makecredential_key_copies_are_wiped);
  RUN_TEST(test_makecredential_unsupported_alg);
  RUN_TEST(test_makecredential_rejected_by_user);
  RUN_TEST(test_makecredential_restores_idle_screen_after_approval);
  RUN_TEST(test_getassertion_restores_idle_screen_after_confirmation);
  RUN_TEST(test_makecredential_rejection_restores_idle_screen);
  RUN_TEST(test_getassertion_account_picker_restores_idle_only_once);
  RUN_TEST(test_reset_restores_idle_screen_after_confirmation);
  RUN_TEST(test_dropped_account_keys_are_zeroized);
  RUN_TEST(test_makecredential_sign_failure_does_not_save);
  RUN_TEST(test_makecredential_store_full);
  RUN_TEST(test_makecredential_store_write_failure_is_not_full);
  RUN_TEST(test_getassertion_by_allow_list);
  RUN_TEST(test_getassertion_up_false_is_silent_probe);
  RUN_TEST(test_getassertion_up_false_preserves_stored_sign_count);
  RUN_TEST(test_getassertion_up_false_skips_account_picker);
  RUN_TEST(test_getassertion_rp_id_mismatch);
  RUN_TEST(test_getassertion_resident_by_rp);
  RUN_TEST(test_getassertion_multiple_accounts);
  RUN_TEST(test_getassertion_picker_timeout_aborts);
  RUN_TEST(test_account_picker_labels_distinguish_same_name);
  RUN_TEST(test_getassertion_no_credentials);
  RUN_TEST(test_getassertion_sign_count_increments);
  RUN_TEST(test_getassertion_legacy_counter_write_failure_denies);
  RUN_TEST(test_getassertion_failed_legacy_counter_load_drops_pending);
  RUN_TEST(test_getassertion_failed_legacy_counter_read_denies);
  RUN_TEST(test_getassertion_record_read_failure_does_not_use_legacy_counter);
  RUN_TEST(test_getassertion_failure_preserves_counter_and_pending);
  RUN_TEST(test_getassertion_user_selected_reflects_selection);
  RUN_TEST(test_store_init_refuses_missing_secret_with_existing_data);
  RUN_TEST(test_pin_uv_token_expires_after_60s);
  RUN_TEST(test_token_survives_15s_registration_prompt);
  RUN_TEST(test_token_survives_15s_authentication_prompt);
  RUN_TEST(test_pin_hash_read_failure_keeps_pin_enforcement);
  RUN_TEST(test_store_init_refuses_missing_secret_with_unreadable_pin);
  RUN_TEST(test_clientpin_get_retries);
  RUN_TEST(test_clientpin_requires_local_confirmation);
  RUN_TEST(test_clientpin_get_uv_retries);
  RUN_TEST(test_clientpin_set_and_get_token);
  RUN_TEST(test_clientpin_wrong_pin_invalid);
  RUN_TEST(test_clientpin_blocked);
  RUN_TEST(test_clientpin_not_set);
  RUN_TEST(test_reset_clears_keys_and_pin);
  RUN_TEST(test_crypto_fake_aes_cbc_hmac);
  RUN_TEST(test_mbedtls_random_fails_closed_without_drbg_seed);
  RUN_TEST(test_mbedtls_reseed_refreshes_hardware_entropy);
  RUN_TEST(test_mbedtls_sha256_hmac_known_answers);
  RUN_TEST(test_mbedtls_aes_cbc_gcm_known_answers);
  RUN_TEST(test_mbedtls_decrypt_failure_wipes_plaintext_buffer);
  RUN_TEST(test_mbedtls_ecdsa_ecdh_known_answers);
  RUN_TEST(test_mbedtls_platform_key_is_fresh);
  RUN_TEST(test_clientpin_setpin_policy_and_protocol);
  RUN_TEST(test_clientpin_change_pin);
  RUN_TEST(test_makecredential_uv_with_verified_token);
  RUN_TEST(test_getassertion_uv_with_verified_token);
  RUN_TEST(test_disconnect_cancel_clears_pending_private_keys);
  RUN_TEST(test_reset_denied_keeps_state);
  RUN_TEST(test_reset_window_starts_at_mark_boot_ready);
  RUN_TEST(test_reset_only_inside_power_on_window);
  RUN_TEST(test_clientpin_protocol_omitted_defaults_to_1);
  RUN_TEST(test_getassertion_failed_reauth_clears_pending);
  RUN_TEST(test_ui_timeout_and_cancel);
  RUN_TEST(test_account_button_map);
  RUN_TEST(test_m5ui_registration_badge_matches_action);
  RUN_TEST(test_ui_select_account_index_convention);
  RUN_TEST(test_pairing_passkey_format);
  RUN_TEST(test_fakeui_pairing_passkey_show_and_clear);
  RUN_TEST(test_statusformat_battery_percent);
  RUN_TEST(test_statusformat_low_battery_threshold);
  RUN_TEST(test_statusformat_ble_state_labels);
  RUN_TEST(test_status_refresh_due_uses_its_own_interval);
  RUN_TEST(test_status_refresh_due_survives_millis_wrap);
  RUN_TEST(test_battery_filter_adopts_first_valid_reading);
  RUN_TEST(test_battery_filter_ignores_single_percent_jitter);
  RUN_TEST(test_battery_filter_adopts_stable_value_after_interval);
  RUN_TEST(test_battery_filter_resets_stability_when_reading_returns);
  RUN_TEST(test_battery_filter_adopts_large_jump_immediately);
  RUN_TEST(test_battery_filter_small_change_waits_for_stability);
  RUN_TEST(test_battery_filter_error_reading_needs_stability);
  RUN_TEST(test_battery_filter_stays_unknown_on_repeated_errors);
  RUN_TEST(test_idle_footer_has_settings_hint);
  RUN_TEST(test_fidoble_connected_is_const_bool_query);
  RUN_TEST(test_fidoble_radio_init_is_separate_from_gatt_start);
  RUN_TEST(test_statusformat_card_rect_both_orientations);
  RUN_TEST(test_idle_body_has_no_ble_status_duplicate);
  RUN_TEST(test_settings_orientation_rotation_mapping);
  RUN_TEST(test_settings_store_sound_defaults_on_and_roundtrip);
  RUN_TEST(test_settings_store_ble_bond_migration_flag);
  RUN_TEST(test_settings_store_roundtrip_and_invalid_values);
  RUN_TEST(test_settings_menu_root_navigation);
  RUN_TEST(test_settings_menu_sound_toggle);
  RUN_TEST(test_settings_menu_orientation_saves_and_applies);
  RUN_TEST(test_settings_menu_accounts_window_and_delete_one);
  RUN_TEST(test_settings_menu_notice_survives_millis_wrap);
  RUN_TEST(test_settings_menu_accounts_25_window_boundaries);
  RUN_TEST(test_settings_menu_delete_all_requires_confirmation);
  RUN_TEST(test_credential_account_manager_maps_store_records);
  RUN_TEST(test_menu_view_scalars_are_default_initialized);
  RUN_TEST(test_settings_menu_view_flags_in_all_states);
  RUN_TEST(test_settings_menu_orientation_preselects_current);
  RUN_TEST(test_settings_menu_list_failure_keeps_entries_and_notices);
  RUN_TEST(test_settings_menu_confirm_all_needs_fresh_list);
  RUN_TEST(test_settings_hold_gate_blocks_hold_started_in_ctap);
  RUN_TEST(test_prompt_cue_gate_one_cue_per_ceremony);
  RUN_TEST(test_menu_row_clipping_to_width);
  RUN_TEST(test_scroll_markers_reflect_window_flags);
  RUN_TEST(test_scroll_marker_placement_clears_pinned_footer);
  RUN_TEST(test_boot_logo_landscape_layout_matches_mockup);
  RUN_TEST(test_boot_logo_portrait_layout_matches_mockup);
  RUN_TEST(test_boot_logo_face_fits_shield_and_nose_inside_head);
  RUN_TEST(test_boot_logo_landscape_text_clears_shield);
  RUN_TEST(test_boot_logo_layout_selects_by_axes);
  RUN_TEST(test_statusformat_status_bar_update_stays_above_prompt_card);
  RUN_TEST(test_statusformat_footer_update_starts_at_card_bottom);
  RUN_TEST(test_statusformat_wrap_text_by_width);
  RUN_TEST(test_statusformat_fit_card_lines_budget);
  RUN_TEST(test_cancelflag_consume_clears_pending_request);
  RUN_TEST(test_ctap_is_cancel_request_both_encodings);
  RUN_TEST(test_ctap_is_cancel_request_bare_three);
  RUN_TEST(test_ctap_is_cancel_request_reordered_map);
  RUN_TEST(test_fidoble_consume_cancel_request_is_bool);
  RUN_TEST(test_fidoble_fido_characteristics_require_mitm);
  RUN_TEST(test_fidoble_pairing_requests_mitm_with_display);
  RUN_TEST(test_fidoble_pairing_requires_mitm);
  RUN_TEST(test_fidoble_bond_cache_rechecks_until_bonded);
  RUN_TEST(test_fidoble_fragment_size_from_mtu);
  RUN_TEST(test_fidoble_queue_full_boundary);
  RUN_TEST(test_fidoble_queue_stops_on_disconnect);
  RUN_TEST(test_fidoble_queued_payloads_are_wiped);
  RUN_TEST(test_cancel_flag_survives_concurrent_ble_callbacks);
  return UNITY_END();
}
