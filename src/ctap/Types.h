#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "../util/Bytes.h"

namespace ctap {

// CTAP2 error codes (CTAP2_ERR_*). Values are the on-wire status bytes and are
// part of the transport contract; do not renumber them.
enum class Status : uint8_t {
  OK = 0x00,
  INVALID_COMMAND = 0x01,
  INVALID_PARAMETER = 0x02,
  INVALID_CBOR = 0x12,
  MISSING_PARAMETER = 0x14,
  CREDENTIAL_EXCLUDED = 0x19,
  INVALID_CREDENTIAL = 0x22,
  UNSUPPORTED_ALGORITHM = 0x26,
  KEY_STORE_FULL = 0x28,
  UNSUPPORTED_OPTION = 0x2B,
  KEEPALIVE_CANCEL = 0x2D,
  NO_CREDENTIALS = 0x2E,
  USER_ACTION_TIMEOUT = 0x2F,
  NOT_ALLOWED = 0x30,
  PIN_INVALID = 0x31,
  PIN_BLOCKED = 0x32,
  PIN_AUTH_INVALID = 0x33,
  PIN_NOT_SET = 0x35,
  PIN_REQUIRED = 0x36,
  PIN_POLICY_VIOLATION = 0x37,
  OPERATION_DENIED = 0x27,
  UP_REQUIRED = 0x3B,
};

inline uint8_t statusCode(Status status) {
  return static_cast<uint8_t>(status);
}

// authenticator* command bytes carried in key 0x01 of the outer request map.
enum class Command : uint8_t {
  MakeCredential = 0x01,
  GetAssertion = 0x02,
  Cancel = 0x03,
  GetInfo = 0x04,
  ClientPin = 0x06,
  Reset = 0x07,
  GetNextAssertion = 0x08,
  Selection = 0x0B,
};

// The standard sizes below are validated by the parsers in Ctap.cpp.
constexpr size_t kClientDataHashSize = 32;
constexpr size_t kMaxCredentialIdLength = 128;
constexpr size_t kMaxCredentialCountInList = 8;
constexpr size_t kMaxUserIdLength = 64;
constexpr size_t kMaxUserNameLength = 128;
constexpr size_t kMaxUserDisplayNameLength = 128;

// authenticatorMakeCredential parameters (outer key 0x02), CTAP 2.0:
//   0x01 clientDataHash      : byte string, exactly 32 bytes (required)
//   0x02 rp                  : map, text key "id" -> rpId (required)
//   0x03 user                : map, byte key "id" -> userId,
//                              text keys "name"/"displayName" (required)
//   0x04 pubKeyCredParams    : array of maps with text key "alg" -> int
//   0x05 excludeList         : array of maps with byte key "id"
//   0x06 extensions          : map (parsed but ignored in this version)
//   0x07 options             : map of text keys "rk", "uv", "up" -> bool
//   0x08 attestation         : uint (0 none, 1 indirect, 2 direct)
//   0x09 pinUvAuthParam      : byte string
//   0x0A pinUvAuthProtocol   : uint (1)
// Keys 0x01..0x09 are the range pinned by the global constraints; 0x0A is the
// standard CTAP 2.0 pinUvAuthProtocol key added by the task interface ruling.
struct MakeCredentialRequest {
  util::Bytes clientDataHash;
  std::string rpId;
  util::Bytes userId;
  std::string userName;
  std::string userDisplayName;
  std::vector<int64_t> algorithms;
  std::vector<util::Bytes> excludeList;
  bool rk = false;
  bool uv = false;
  bool up = false;
  uint8_t attestation = 0;
  util::Bytes pinUvAuthParam;
  uint8_t pinUvAuthProtocol = 0;
};

// authenticatorGetAssertion parameters (outer key 0x02), CTAP 2.0:
//   0x01 rpId                : text string (required)
//   0x02 clientDataHash      : byte string, exactly 32 bytes (required)
//   0x03 allowList           : array of maps with byte key "id"
//   0x04 extensions          : map (parsed but ignored in this version)
//   0x05 options             : map of text keys "rk", "uv", "up" -> bool
//   0x06 pinUvAuthParam      : byte string
//   0x07 pinUvAuthProtocol   : uint (1)
struct GetAssertionRequest {
  std::string rpId;
  util::Bytes clientDataHash;
  std::vector<util::Bytes> allowList;
  bool rk = false;
  bool uv = false;
  // CTAP 2.0 option "up" defaults to true when the key is absent. A client may
  // set it to false for a silent credential probe (Chrome does this before the
  // real assertion), which must not show a prompt or set the UP flag.
  bool up = true;
  util::Bytes pinUvAuthParam;
  uint8_t pinUvAuthProtocol = 0;
};

// authenticatorClientPIN parameters (outer key 0x02), CTAP 2.0:
//   0x01 pinUvAuthProtocol   : uint (1)
//   0x02 subCommand          : uint (1 getPINRetries, 2 getKeyAgreement,
//                                  3 setPIN, 4 changePIN, 5 getPINToken)
//   0x03 keyAgreement        : map with key 1 -> COSE public key (bytes)
//   0x04 pinUvAuthParam      : byte string
//   0x05 newPinEnvelope      : byte string
//   0x06 pinHashEnvelope     : byte string
struct ClientPinRequest {
  uint8_t pinUvAuthProtocol = 0;
  uint8_t subCommand = 0;
  util::Bytes keyAgreement;
  util::Bytes pinUvAuthParam;
  util::Bytes newPinEnvelope;
  util::Bytes pinHashEnvelope;
};

}  // namespace ctap
