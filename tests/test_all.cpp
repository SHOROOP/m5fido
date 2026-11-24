#include <unity.h>

#include <cstdint>
#include <vector>

#include "../src/cbor/Cbor.cpp"

namespace {

util::ByteSpan spanOf(const util::Bytes& bytes) {
  return util::ByteSpan{bytes.data(), bytes.size()};
}

util::ByteSpan spanOf(const uint8_t* data, size_t size) {
  return util::ByteSpan{data, size};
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

}  // namespace

void test_harness_alive(void) {
  TEST_ASSERT_EQUAL_INT(2, 1 + 1);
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

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_harness_alive);
  RUN_TEST(test_cbor_unsigned_boundaries);
  RUN_TEST(test_cbor_negative_boundaries);
  RUN_TEST(test_cbor_bytes_and_text);
  RUN_TEST(test_cbor_nested_map);
  RUN_TEST(test_cbor_rejects_malformed);
  RUN_TEST(test_cbor_writer_overflow);
  RUN_TEST(test_cbor_bool_and_null);
  return UNITY_END();
}
