#include "Ctap.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "../cbor/Cbor.h"
#include "../fido2/Authenticator.h"

namespace ctap {
namespace {

using cbor::Reader;
using cbor::Type;
using cbor::Writer;

// Guards against hostile inputs claiming huge collections. Real CTAP messages
// carry at most a handful of descriptors or algorithms.
constexpr size_t kMaxListItems = 64;

// A COSE_Key needs at most a map with scalar values (optionally one nested
// array). Refuse deeper keyAgreement structures before recursing so hostile
// input cannot exhaust the ESP32 task stack.
constexpr size_t kMaxCopyDepth = 4;

bool skipValue(Reader& reader) {
  Type type = Type::Null;
  return reader.next(type) && reader.skip();
}

std::string textToString(util::ByteSpan span) {
  if (span.size == 0) {
    return std::string();
  }
  return std::string(reinterpret_cast<const char*>(span.data), span.size);
}

bool readTextKey(Reader& reader, std::string& key) {
  Type type = Type::Null;
  util::ByteSpan span;
  if (!reader.next(type) || type != Type::Text || !reader.readText(span)) {
    return false;
  }
  key = textToString(span);
  return true;
}

Status readBytesValue(Reader& reader, util::Bytes& out) {
  Type type = Type::Null;
  util::ByteSpan span;
  if (!reader.next(type) || type != Type::Bytes || !reader.readBytes(span)) {
    return Status::INVALID_CBOR;
  }
  out = util::toBytes(span);
  return Status::OK;
}

Status readTextValue(Reader& reader, std::string& out) {
  Type type = Type::Null;
  util::ByteSpan span;
  if (!reader.next(type) || type != Type::Text || !reader.readText(span)) {
    return Status::INVALID_CBOR;
  }
  out = textToString(span);
  return Status::OK;
}

Status readUint8Value(Reader& reader, uint8_t& out) {
  Type type = Type::Null;
  uint64_t value = 0;
  if (!reader.next(type) || type != Type::Uint || !reader.readUint(value)) {
    return Status::INVALID_CBOR;
  }
  if (value > 0xFF) {
    return Status::INVALID_PARAMETER;
  }
  out = static_cast<uint8_t>(value);
  return Status::OK;
}

bool enterMap(Reader& reader, size_t& count) {
  Type type = Type::Null;
  return reader.next(type) && type == Type::Map && reader.enterMap(count);
}

bool enterArray(Reader& reader, size_t& count) {
  Type type = Type::Null;
  return reader.next(type) && type == Type::Array && reader.enterArray(count);
}

// Copies one well-formed CBOR item into `writer`. Used to retain the raw
// keyAgreement COSE_Key without depending on its internal field order.
// `depth` is bounded by kMaxCopyDepth because the input is attacker-controlled.
bool copyItem(Reader& reader, Writer& writer, size_t depth) {
  if (depth >= kMaxCopyDepth) {
    return false;
  }
  Type type = Type::Null;
  if (!reader.next(type)) {
    return false;
  }
  switch (type) {
    case Type::Uint: {
      uint64_t value = 0;
      return reader.readUint(value) && writer.writeUint(value);
    }
    case Type::Nint: {
      int64_t value = 0;
      return reader.readInt(value) && writer.writeInt(value);
    }
    case Type::Bytes: {
      util::ByteSpan value;
      return reader.readBytes(value) && writer.writeBytes(value);
    }
    case Type::Text: {
      util::ByteSpan value;
      return reader.readText(value) && writer.writeText(value);
    }
    case Type::Bool: {
      bool value = false;
      return reader.readBool(value) && writer.writeBool(value);
    }
    case Type::Null:
      return reader.skip() && writer.writeNull();
    case Type::Array: {
      size_t count = 0;
      if (!reader.enterArray(count) || !writer.beginArray(count)) {
        return false;
      }
      for (size_t i = 0; i < count; ++i) {
        if (!copyItem(reader, writer, depth + 1)) {
          return false;
        }
      }
      return true;
    }
    case Type::Map: {
      size_t count = 0;
      if (!reader.enterMap(count) || !writer.beginMap(count)) {
        return false;
      }
      for (size_t i = 0; i < count; ++i) {
        if (!copyItem(reader, writer, depth + 1) ||
            !copyItem(reader, writer, depth + 1)) {
          return false;
        }
      }
      return true;
    }
  }
  return false;
}

Status parseRp(Reader& reader, std::string& rpId) {
  size_t count = 0;
  if (!enterMap(reader, count)) {
    return Status::INVALID_CBOR;
  }
  bool foundId = false;
  for (size_t i = 0; i < count; ++i) {
    std::string key;
    if (!readTextKey(reader, key)) {
      return Status::INVALID_CBOR;
    }
    if (key == "id") {
      foundId = true;
      const Status status = readTextValue(reader, rpId);
      if (status != Status::OK) {
        return status;
      }
    } else if (!skipValue(reader)) {
      return Status::INVALID_CBOR;
    }
  }
  if (!foundId) {
    return Status::MISSING_PARAMETER;
  }
  return Status::OK;
}

Status parseUser(Reader& reader, MakeCredentialRequest& request) {
  size_t count = 0;
  if (!enterMap(reader, count)) {
    return Status::INVALID_CBOR;
  }
  bool foundId = false;
  for (size_t i = 0; i < count; ++i) {
    std::string key;
    if (!readTextKey(reader, key)) {
      return Status::INVALID_CBOR;
    }
    Status status = Status::OK;
    if (key == "id") {
      foundId = true;
      status = readBytesValue(reader, request.userId);
    } else if (key == "name") {
      status = readTextValue(reader, request.userName);
    } else if (key == "displayName") {
      status = readTextValue(reader, request.userDisplayName);
    } else if (!skipValue(reader)) {
      return Status::INVALID_CBOR;
    }
    if (status != Status::OK) {
      return status;
    }
    if (key == "id" && request.userId.size() > kMaxUserIdLength) {
      return Status::INVALID_PARAMETER;
    }
    if (key == "name" && request.userName.size() > kMaxUserNameLength) {
      return Status::INVALID_PARAMETER;
    }
    if (key == "displayName" &&
        request.userDisplayName.size() > kMaxUserDisplayNameLength) {
      return Status::INVALID_PARAMETER;
    }
  }
  if (!foundId) {
    return Status::MISSING_PARAMETER;
  }
  return Status::OK;
}

Status parseAlgorithms(Reader& reader, std::vector<int64_t>& algorithms) {
  size_t count = 0;
  if (!enterArray(reader, count)) {
    return Status::INVALID_CBOR;
  }
  if (count > kMaxListItems) {
    return Status::INVALID_PARAMETER;
  }
  for (size_t i = 0; i < count; ++i) {
    size_t fields = 0;
    if (!enterMap(reader, fields)) {
      return Status::INVALID_CBOR;
    }
    bool foundAlg = false;
    int64_t alg = 0;
    for (size_t j = 0; j < fields; ++j) {
      std::string key;
      if (!readTextKey(reader, key)) {
        return Status::INVALID_CBOR;
      }
      if (key == "alg") {
        Type type = Type::Null;
        if (!reader.next(type)) {
          return Status::INVALID_CBOR;
        }
        // COSE "alg" is always an integer (CBOR uint or nint); a text/array
        // value is a malformed descriptor, not a CBOR syntax error.
        if (type != Type::Uint && type != Type::Nint) {
          return Status::INVALID_PARAMETER;
        }
        if (!reader.readInt(alg)) {
          return Status::INVALID_CBOR;
        }
        foundAlg = true;
      } else if (!skipValue(reader)) {
        return Status::INVALID_CBOR;
      }
    }
    if (!foundAlg) {
      return Status::INVALID_PARAMETER;
    }
    algorithms.push_back(alg);
  }
  if (count == 0) {
    return Status::INVALID_PARAMETER;
  }
  return Status::OK;
}

Status parseCredentialList(Reader& reader, std::vector<util::Bytes>& list) {
  size_t count = 0;
  if (!enterArray(reader, count)) {
    return Status::INVALID_CBOR;
  }
  if (count > kMaxCredentialCountInList) {
    return Status::INVALID_PARAMETER;
  }
  for (size_t i = 0; i < count; ++i) {
    size_t fields = 0;
    if (!enterMap(reader, fields)) {
      return Status::INVALID_CBOR;
    }
    bool foundId = false;
    for (size_t j = 0; j < fields; ++j) {
      std::string key;
      if (!readTextKey(reader, key)) {
        return Status::INVALID_CBOR;
      }
      if (key == "id") {
        util::Bytes id;
        const Status status = readBytesValue(reader, id);
        if (status != Status::OK) {
          return status;
        }
        if (id.size() > kMaxCredentialIdLength) {
          return Status::INVALID_PARAMETER;
        }
        list.push_back(id);
        foundId = true;
      } else if (!skipValue(reader)) {
        return Status::INVALID_CBOR;
      }
    }
    if (!foundId) {
      return Status::INVALID_PARAMETER;
    }
  }
  return Status::OK;
}

Status parseOptionFlags(Reader& reader, bool& rk, bool& uv, bool& up) {
  size_t count = 0;
  if (!enterMap(reader, count)) {
    return Status::INVALID_CBOR;
  }
  for (size_t i = 0; i < count; ++i) {
    std::string key;
    if (!readTextKey(reader, key)) {
      return Status::INVALID_CBOR;
    }
    Type type = Type::Null;
    bool value = false;
    if (key == "rk" || key == "uv" || key == "up") {
      if (!reader.next(type) || type != Type::Bool ||
          !reader.readBool(value)) {
        return Status::INVALID_CBOR;
      }
      if (key == "rk") {
        rk = value;
      } else if (key == "uv") {
        uv = value;
      } else {
        up = value;
      }
    } else if (!skipValue(reader)) {
      return Status::INVALID_CBOR;
    }
  }
  return Status::OK;
}

Status parseMakeCredential(Reader& reader, MakeCredentialRequest& request) {
  size_t count = 0;
  if (!enterMap(reader, count)) {
    return Status::INVALID_CBOR;
  }
  bool haveHash = false;
  bool haveRp = false;
  bool haveUser = false;
  bool haveAlgorithms = false;
  for (size_t i = 0; i < count; ++i) {
    Type type = Type::Null;
    uint64_t key = 0;
    if (!reader.next(type) || type != Type::Uint || !reader.readUint(key)) {
      return Status::INVALID_CBOR;
    }
    Status status = Status::OK;
    switch (key) {
      case 0x01:
        haveHash = true;
        status = readBytesValue(reader, request.clientDataHash);
        break;
      case 0x02:
        haveRp = true;
        status = parseRp(reader, request.rpId);
        break;
      case 0x03:
        haveUser = true;
        status = parseUser(reader, request);
        break;
      case 0x04:
        haveAlgorithms = true;
        status = parseAlgorithms(reader, request.algorithms);
        break;
      case 0x05:
        status = parseCredentialList(reader, request.excludeList);
        break;
      case 0x06:  // extensions -- parsed, not supported in this version.
        status = skipValue(reader) ? Status::OK : Status::INVALID_CBOR;
        break;
      case 0x07:
        status = parseOptionFlags(reader, request.rk, request.uv, request.up);
        break;
      case 0x08:
        if (!reader.next(type)) return Status::INVALID_CBOR;
        // CTAP 2.1 and Windows put pinUvAuthParam here; older CTAP 2.0 clients
        // put attestation here. Accept either representation.
        if (type == Type::Bytes) {
          util::ByteSpan span;
          if (!reader.readBytes(span)) {
            return Status::INVALID_CBOR;
          }
          request.pinUvAuthParam.assign(span.data, span.data + span.size);
        } else if (type == Type::Uint) {
          uint64_t value = 0;
          if (!reader.readUint(value) || value > 0xFF) {
            return Status::INVALID_CBOR;
          }
          request.attestation = static_cast<uint8_t>(value);
        } else if (!reader.skip()) {
          return Status::INVALID_CBOR;
        }
        break;
      case 0x09:
        if (!reader.next(type)) return Status::INVALID_CBOR;
        // Newer layout uses this for pinUvAuthProtocol; older one for
        // pinUvAuthParam.
        if (type == Type::Uint) {
          uint64_t value = 0;
          if (!reader.readUint(value) || value > 0xFF) {
            return Status::INVALID_CBOR;
          }
          request.pinUvAuthProtocol = static_cast<uint8_t>(value);
        } else if (type == Type::Bytes) {
          util::ByteSpan span;
          if (!reader.readBytes(span)) {
            return Status::INVALID_CBOR;
          }
          request.pinUvAuthParam.assign(span.data, span.data + span.size);
        } else if (!reader.skip()) {
          return Status::INVALID_CBOR;
        }
        break;
      case 0x0A:
        if (!reader.next(type)) return Status::INVALID_CBOR;
        // Legacy CTAP 2.0 layout used this for pinUvAuthProtocol.
        if (type == Type::Uint) {
          uint64_t value = 0;
          if (!reader.readUint(value) || value > 0xFF) {
            return Status::INVALID_CBOR;
          }
          request.pinUvAuthProtocol = static_cast<uint8_t>(value);
        } else if (!reader.skip()) {
          return Status::INVALID_CBOR;
        }
        break;
      default:
        status = skipValue(reader) ? Status::OK : Status::INVALID_CBOR;
        break;
    }
    if (status != Status::OK) {
      return status;
    }
  }
  if (!haveHash || !haveRp || !haveUser) {
    return Status::MISSING_PARAMETER;
  }
  if (request.clientDataHash.size() != kClientDataHashSize ||
      request.rpId.empty() || (haveAlgorithms && request.algorithms.empty())) {
    return Status::INVALID_PARAMETER;
  }
  return Status::OK;
}

Status parseGetAssertion(Reader& reader, GetAssertionRequest& request) {
  size_t count = 0;
  if (!enterMap(reader, count)) {
    return Status::INVALID_CBOR;
  }
  bool haveRpId = false;
  bool haveHash = false;
  for (size_t i = 0; i < count; ++i) {
    Type type = Type::Null;
    uint64_t key = 0;
    if (!reader.next(type) || type != Type::Uint || !reader.readUint(key)) {
      return Status::INVALID_CBOR;
    }
    Status status = Status::OK;
    switch (key) {
      case 0x01:
        haveRpId = true;
        status = readTextValue(reader, request.rpId);
        break;
      case 0x02:
        haveHash = true;
        status = readBytesValue(reader, request.clientDataHash);
        break;
      case 0x03:
        status = parseCredentialList(reader, request.allowList);
        break;
      case 0x04:  // extensions
        status = skipValue(reader) ? Status::OK : Status::INVALID_CBOR;
        break;
      case 0x05:
        status = parseOptionFlags(reader, request.rk, request.uv, request.up);
        break;
      case 0x06:
        status = readBytesValue(reader, request.pinUvAuthParam);
        break;
      case 0x07:
        status = readUint8Value(reader, request.pinUvAuthProtocol);
        break;
      default:
        status = skipValue(reader) ? Status::OK : Status::INVALID_CBOR;
        break;
    }
    if (status != Status::OK) {
      return status;
    }
  }
  if (!haveRpId || !haveHash) {
    return Status::MISSING_PARAMETER;
  }
  if (request.rpId.empty() ||
      request.clientDataHash.size() != kClientDataHashSize) {
    return Status::INVALID_PARAMETER;
  }
  return Status::OK;
}

Status parseClientPin(Reader& reader, ClientPinRequest& request) {
  size_t count = 0;
  if (!enterMap(reader, count)) {
    return Status::INVALID_CBOR;
  }
  bool haveSubCommand = false;
  for (size_t i = 0; i < count; ++i) {
    Type type = Type::Null;
    uint64_t key = 0;
    if (!reader.next(type) || type != Type::Uint || !reader.readUint(key)) {
      return Status::INVALID_CBOR;
    }
    Status status = Status::OK;
    switch (key) {
      case 0x01:
        status = readUint8Value(reader, request.pinUvAuthProtocol);
        break;
      case 0x02:
        haveSubCommand = true;
        status = readUint8Value(reader, request.subCommand);
        break;
      case 0x03: {
        // COSE_Key maps are retained verbatim so clientPIN can decode them
        // later without the parser needing to know their field layout.
        uint8_t buffer[256];
        Writer writer(buffer, sizeof(buffer));
        if (!copyItem(reader, writer, 0)) {
          return Status::INVALID_CBOR;
        }
        const util::ByteSpan encoded = writer.result();
        request.keyAgreement.assign(encoded.data, encoded.data + encoded.size);
        break;
      }
      case 0x04:
        status = readBytesValue(reader, request.pinUvAuthParam);
        break;
      case 0x05:
        status = readBytesValue(reader, request.newPinEnvelope);
        break;
      case 0x06:
        status = readBytesValue(reader, request.pinHashEnvelope);
        break;
      default:
        status = skipValue(reader) ? Status::OK : Status::INVALID_CBOR;
        break;
    }
    if (status != Status::OK) {
      return status;
    }
  }
  return haveSubCommand ? Status::OK : Status::MISSING_PARAMETER;
}

// First pass: locate the command byte while validating the outer map.
Status findCommand(util::ByteSpan request, Command& command, bool& found) {
  Reader reader(request);
  Type type = Type::Null;
  if (!reader.next(type)) {
    return Status::INVALID_CBOR;
  }

  // CTAP2 encoders (including Chrome) send parameterless commands such as
  // authenticatorGetInfo as a single bare CBOR uint instead of a map.
  if (type == Type::Uint) {
    uint64_t raw = 0;
    if (!reader.readUint(raw) || raw > 0xFF || !reader.done()) {
      return Status::INVALID_CBOR;
    }
    command = static_cast<Command>(static_cast<uint8_t>(raw));
    found = true;
    return Status::OK;
  }

  size_t count = 0;
  if (type != Type::Map || !reader.enterMap(count)) {
    return Status::INVALID_CBOR;
  }
  for (size_t i = 0; i < count; ++i) {
    Type type = Type::Null;
    uint64_t key = 0;
    if (!reader.next(type) || type != Type::Uint || !reader.readUint(key)) {
      return Status::INVALID_CBOR;
    }
    if (key == 0x01) {
      uint64_t raw = 0;
      if (!reader.next(type) || type != Type::Uint || !reader.readUint(raw) ||
          raw > 0xFF) {
        return Status::INVALID_CBOR;
      }
      command = static_cast<Command>(static_cast<uint8_t>(raw));
      found = true;
    } else if (!skipValue(reader)) {
      return Status::INVALID_CBOR;
    }
  }
  if (!reader.done()) {
    return Status::INVALID_CBOR;
  }
  return Status::OK;
}

// Second pass: hand the parameters map (key 0x02) to a command-specific parser.
template <typename Parse>
Status parseParams(util::ByteSpan request, Parse parse, bool& found) {
  Reader reader(request);
  size_t count = 0;
  if (!enterMap(reader, count)) {
    return Status::INVALID_CBOR;
  }
  for (size_t i = 0; i < count; ++i) {
    Type type = Type::Null;
    uint64_t key = 0;
    if (!reader.next(type) || type != Type::Uint || !reader.readUint(key)) {
      return Status::INVALID_CBOR;
    }
    if (key == 0x02) {
      found = true;
      const Status status = parse(reader);
      if (status != Status::OK) {
        return status;
      }
      continue;  // Still consume any entries following the parameters.
    }
    if (!skipValue(reader)) {
      return Status::INVALID_CBOR;
    }
  }
  return reader.done() ? Status::OK : Status::INVALID_CBOR;
}

// Windows' BLE stack prefixes CTAP requests with a one-byte command ID and
// puts only the parameters into the following CBOR map, e.g. 0x06 || {1:1,
// 2:2} instead of {1:6, 2:{1:1, 2:2}}. Normalize that form into the standard
// CBOR command map before parsing.
bool hasCommandPrefix(uint8_t value) {
  switch (value) {
    case 0x01:  // makeCredential
    case 0x02:  // getAssertion
    case 0x03:  // cancel
    case 0x04:  // getInfo
    case 0x06:  // clientPIN
    case 0x07:  // reset
    case 0x0B:  // selection
      return true;
    default:
      return false;
  }
}

bool normalizeCommandPrefix(util::ByteSpan request, util::Bytes& normalized) {
  if (request.size < 2 || !hasCommandPrefix(request.data[0])) {
    return false;
  }
  // The byte after the command must be a definite-length CBOR map (major 5).
  if ((request.data[1] & 0xE0) != 0xA0) {
    return false;
  }
  normalized.clear();
  normalized.push_back(0xA2);  // map with two entries
  normalized.push_back(0x01);  // command key
  normalized.push_back(request.data[0]);
  normalized.push_back(0x02);  // parameters key
  normalized.insert(normalized.end(), request.data + 1,
                    request.data + request.size);
  return true;
}

}  // namespace

bool isCancelRequest(util::ByteSpan request) {
  util::Bytes normalized;
  if (normalizeCommandPrefix(request, normalized)) {
    request = util::ByteSpan(normalized.data(), normalized.size());
  }
  Command command = static_cast<Command>(0);
  bool haveCommand = false;
  return findCommand(request, command, haveCommand) == Status::OK &&
         haveCommand && command == Command::Cancel;
}

Status dispatch(util::ByteSpan request, util::Bytes& response,
                fido2::Authenticator& authenticator) {
  response.clear();

  util::Bytes normalized;
  if (normalizeCommandPrefix(request, normalized)) {
    request = util::ByteSpan(normalized.data(), normalized.size());
  }

  Command command = static_cast<Command>(0);
  bool haveCommand = false;
  Status status = findCommand(request, command, haveCommand);
  if (status != Status::OK) {
    return status;
  }
  if (!haveCommand) {
    return Status::INVALID_COMMAND;
  }

  switch (command) {
    case Command::GetInfo:
      return authenticator.getInfo(response);
    case Command::Cancel:
      authenticator.cancel();
      return Status::OK;
    case Command::Reset:
      return authenticator.reset();
    case Command::MakeCredential: {
      MakeCredentialRequest parsed;
      bool haveParams = false;
      status = parseParams(request,
                           [&parsed](Reader& reader) {
                             return parseMakeCredential(reader, parsed);
                           },
                           haveParams);
      if (status != Status::OK) {
        return status;
      }
      if (!haveParams) {
        return Status::MISSING_PARAMETER;
      }
      return authenticator.makeCredential(parsed, response);
    }
    case Command::GetAssertion: {
      GetAssertionRequest parsed;
      bool haveParams = false;
      status = parseParams(request,
                           [&parsed](Reader& reader) {
                             return parseGetAssertion(reader, parsed);
                           },
                           haveParams);
      if (status != Status::OK) {
        return status;
      }
      if (!haveParams) {
        return Status::MISSING_PARAMETER;
      }
      return authenticator.getAssertion(parsed, response);
    }
    case Command::ClientPin: {
      ClientPinRequest parsed;
      bool haveParams = false;
      status = parseParams(request,
                           [&parsed](Reader& reader) {
                             return parseClientPin(reader, parsed);
                           },
                           haveParams);
      if (status != Status::OK) {
        return status;
      }
      if (!haveParams) {
        return Status::MISSING_PARAMETER;
      }
      return authenticator.clientPin(parsed, response);
    }
    case Command::GetNextAssertion:
      return authenticator.getNextAssertion(response);
    case Command::Selection:
      return authenticator.selection(response);
    default:
      return Status::INVALID_COMMAND;
  }
}

}  // namespace ctap
