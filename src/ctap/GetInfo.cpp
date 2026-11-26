#include "Ctap.h"

#include <cstddef>
#include <cstdint>

#include "../cbor/Cbor.h"

namespace ctap {
namespace {

util::ByteSpan ascii(const char* text, size_t length) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text), length);
}

}  // namespace

Status encodeGetInfo(util::Bytes& response) {
  // Project-unique 16-byte AAGUID: ASCII "m5STICK-FIDO2BLE".
  const uint8_t aaguid[16] = {0x6D, 0x35, 0x53, 0x54, 0x49, 0x43, 0x4B, 0x2D,
                              0x46, 0x49, 0x44, 0x4F, 0x32, 0x42, 0x4C, 0x45};

  // Fixed buffer; the encoded response is far smaller than 512 bytes. The
  // writer latches on overflow, so a future field addition cannot corrupt it.
  uint8_t buffer[512];
  cbor::Writer writer(buffer, sizeof(buffer));

  // Nine entries: keys 0x01 and 0x03..0x0A. Extension key 0x02 is omitted
  // because no extensions are advertised by this version.
  if (!writer.beginMap(9)) return Status::INVALID_PARAMETER;

  // 0x01 versions: FIDO_2_0 only; FIDO_2_1 is never announced.
  if (!writer.writeUint(0x01)) return Status::INVALID_PARAMETER;
  if (!writer.beginArray(1)) return Status::INVALID_PARAMETER;
  if (!writer.writeText(ascii("FIDO_2_0", 8))) return Status::INVALID_PARAMETER;

  // 0x03 AAGUID
  if (!writer.writeUint(0x03)) return Status::INVALID_PARAMETER;
  if (!writer.writeBytes(util::ByteSpan(aaguid, sizeof(aaguid)))) {
    return Status::INVALID_PARAMETER;
  }

  // 0x04 options
  if (!writer.writeUint(0x04)) return Status::INVALID_PARAMETER;
  if (!writer.beginMap(6)) return Status::INVALID_PARAMETER;
  if (!writer.writeText(ascii("plat", 4)) || !writer.writeBool(false)) {
    return Status::INVALID_PARAMETER;
  }
  if (!writer.writeText(ascii("rk", 2)) || !writer.writeBool(true)) {
    return Status::INVALID_PARAMETER;
  }
  if (!writer.writeText(ascii("up", 2)) || !writer.writeBool(true)) {
    return Status::INVALID_PARAMETER;
  }
  // No built-in UV method exists: PIN is handled through clientPIN, and
  // Windows treats uv=true as an invitation to run its PIN/UV flow (which it
  // caches across pairings). Advertising false lets cross-platform clients use
  // the button-only UP flow while PIN commands remain available on request.
  if (!writer.writeText(ascii("uv", 2)) || !writer.writeBool(false)) {
    return Status::INVALID_PARAMETER;
  }
  if (!writer.writeText(ascii("clientPin", 9)) || !writer.writeBool(true)) {
    return Status::INVALID_PARAMETER;
  }
  if (!writer.writeText(ascii("pinUvAuthToken", 14)) ||
      !writer.writeBool(true)) {
    return Status::INVALID_PARAMETER;
  }

  // 0x05 maxMsgSize
  if (!writer.writeUint(0x05) || !writer.writeUint(4096)) {
    return Status::INVALID_PARAMETER;
  }

  // 0x06 pinUvAuthProtocols: protocol 1 only.
  if (!writer.writeUint(0x06) || !writer.beginArray(1) ||
      !writer.writeUint(1)) {
    return Status::INVALID_PARAMETER;
  }

  // 0x07 maxCredentialCountInList
  if (!writer.writeUint(0x07) ||
      !writer.writeUint(kMaxCredentialCountInList)) {
    return Status::INVALID_PARAMETER;
  }

  // 0x08 maxCredentialIdLength
  if (!writer.writeUint(0x08) || !writer.writeUint(kMaxCredentialIdLength)) {
    return Status::INVALID_PARAMETER;
  }

  // 0x09 transports
  if (!writer.writeUint(0x09) || !writer.beginArray(1) ||
      !writer.writeText(ascii("ble", 3))) {
    return Status::INVALID_PARAMETER;
  }

  // 0x0A algorithms: ES256 only.
  if (!writer.writeUint(0x0A) || !writer.beginArray(1) ||
      !writer.beginMap(2) || !writer.writeText(ascii("type", 4)) ||
      !writer.writeText(ascii("public-key", 10)) ||
      !writer.writeText(ascii("alg", 3)) || !writer.writeInt(-7)) {
    return Status::INVALID_PARAMETER;
  }

  const util::ByteSpan encoded = writer.result();
  response.assign(encoded.data, encoded.data + encoded.size);
  return Status::OK;
}

}  // namespace ctap
