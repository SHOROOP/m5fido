#include "Ctap.h"

#include <cstddef>
#include <cstdint>

#include "../cbor/Cbor.h"
#include "../fido2/Authenticator.h"

namespace fido2 {
namespace {

using cbor::Reader;
using cbor::Type;
using cbor::Writer;

constexpr size_t kSharedSecretSize = 32;
constexpr size_t kTokenSize = 16;
constexpr size_t kPaddedPinSize = 64;
constexpr size_t kMinPinLength = 4;
constexpr size_t kMaxPinLength = 63;

util::ByteSpan cpSpan(const util::Bytes& bytes) {
  return util::ByteSpan(bytes.data(), bytes.size());
}

bool cpConstantTimeEqual(util::ByteSpan left, util::ByteSpan right) {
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

// CTAP PIN/UV auth protocol 1 cpAuthenticate(): first 16 bytes of HMAC-SHA-256.
util::Bytes cpAuthenticate(crypto::Crypto& crypto, util::ByteSpan key,
                         util::ByteSpan message) {
  const util::Bytes mac = crypto.hmacSha256(key, message);
  if (mac.size() < kTokenSize) {
    return util::Bytes{};
  }
  return util::Bytes(mac.begin(), mac.begin() + kTokenSize);
}

bool cpVerifyAuthenticate(crypto::Crypto& crypto, util::ByteSpan key,
                        util::ByteSpan message, util::ByteSpan signature) {
  const util::Bytes expected = cpAuthenticate(crypto, key, message);
  return expected.size() == kTokenSize &&
         cpConstantTimeEqual(cpSpan(expected), signature);
}

// Rebuilds 0x04 || X || Y from the platform's COSE_Key. Only the parameters
// needed for P-256 ECDH are accepted; unexpected types are rejected.
bool cpParseCosePublic(util::ByteSpan encoded, util::Bytes& pub) {
  pub.clear();
  if (encoded.data == nullptr || encoded.size == 0) {
    return false;
  }
  Reader reader(encoded);
  Type type = Type::Null;
  size_t count = 0;
  if (!reader.next(type) || type != Type::Map || !reader.enterMap(count) ||
      count < 5 || count > 8) {
    return false;
  }
  util::Bytes x;
  util::Bytes y;
  for (size_t i = 0; i < count; ++i) {
    if (!reader.next(type)) {
      return false;
    }
    int64_t key = 0;
    if (type == Type::Uint) {
      uint64_t raw = 0;
      if (!reader.readUint(raw) || raw > 0x7FFFFFFFFFFFFFFFULL) {
        return false;
      }
      key = static_cast<int64_t>(raw);
    } else if (type == Type::Nint) {
      if (!reader.readInt(key)) {
        return false;
      }
    } else {
      return false;
    }

    if (key == -2 || key == -3) {
      util::ByteSpan coordinate;
      if (!reader.readBytes(coordinate) || coordinate.size != 32) {
        return false;
      }
      util::Bytes& target = (key == -2) ? x : y;
      target.assign(coordinate.data, coordinate.data + coordinate.size);
      continue;
    }
    if (key == 1) {  // kty: EC2
      uint64_t value = 0;
      if (!reader.next(type) || type != Type::Uint ||
          !reader.readUint(value) || value != 2) {
        return false;
      }
    } else if (key == 3) {  // alg: ECDH-ES + HKDF-256
      int64_t value = 0;
      if (!reader.next(type) ||
          (type != Type::Uint && type != Type::Nint) ||
          !reader.readInt(value) || value != -25) {
        return false;
      }
    } else if (key == -1) {  // crv: P-256
      uint64_t value = 0;
      if (!reader.next(type) || type != Type::Uint ||
          !reader.readUint(value) || value != 1) {
        return false;
      }
    } else if (!reader.skip()) {
      return false;
    }
  }
  if (!reader.done() || x.size() != 32 || y.size() != 32) {
    return false;
  }
  pub.push_back(0x04);
  pub.insert(pub.end(), x.begin(), x.end());
  pub.insert(pub.end(), y.begin(), y.end());
  return true;
}

// getPublicKey() for the volatile key agreement pair: kty=2, alg=-25, crv=1.
bool cpWriteCosePublic(Writer& writer, util::ByteSpan publicKey) {
  if (publicKey.size != 65 || publicKey.data == nullptr ||
      publicKey.data[0] != 0x04) {
    return false;
  }
  return writer.beginMap(5) &&
         writer.writeUint(1) && writer.writeUint(2) &&
         writer.writeUint(3) && writer.writeInt(-25) &&
         writer.writeInt(-1) && writer.writeUint(1) &&
         writer.writeInt(-2) &&
         writer.writeBytes(util::ByteSpan(publicKey.data + 1, 32)) &&
         writer.writeInt(-3) &&
         writer.writeBytes(util::ByteSpan(publicKey.data + 33, 32));
}

// ecdh(peerCoseKey) followed by kdf(Z) = SHA-256(Z).
bool cpDeriveSharedSecret(crypto::Crypto& crypto, util::ByteSpan localPriv,
                        util::ByteSpan keyAgreement, util::Bytes& shared) {
  shared.clear();
  util::Bytes platformPub;
  if (!cpParseCosePublic(keyAgreement, platformPub)) {
    return false;
  }
  util::Bytes z;
  util::SecureClearGuard clearZ(z);
  if (!crypto.ecdhP256(localPriv, cpSpan(platformPub), z) ||
      z.size() != kSharedSecretSize) {
    return false;
  }
  shared = crypto.sha256(cpSpan(z));
  return shared.size() == kSharedSecretSize;
}

// The right-padded new PIN is 64 bytes; the last 0x00 at least is mandatory.
bool cpUnpaddedPin(util::ByteSpan padded, util::Bytes& pin) {
  pin.clear();
  if (padded.data == nullptr || padded.size != kPaddedPinSize) {
    return false;
  }
  size_t length = padded.size;
  while (length > 0 && padded.data[length - 1] == 0) {
    --length;
  }
  pin.assign(padded.data, padded.data + length);
  return pin.size() >= kMinPinLength && pin.size() <= kMaxPinLength;
}

// A PIN failure consumes a retry; the store reports the blocked state once
// retries reach zero.
ctap::Status cpPinFailureStatus(storage::CredentialStore& store) {
  return store.pinRetries() == 0 ? ctap::Status::PIN_BLOCKED
                                 : ctap::Status::PIN_INVALID;
}

ctap::Status cpEncodeResponse(uint8_t key, util::ByteSpan value,
                              util::Bytes& response) {
  uint8_t buffer[128];
  Writer writer(buffer, sizeof(buffer));
  if (!writer.beginMap(1) || !writer.writeUint(key) ||
      !writer.writeBytes(value)) {
    return ctap::Status::INVALID_PARAMETER;
  }
  const util::ByteSpan encoded = writer.result();
  response.assign(encoded.data, encoded.data + encoded.size);
  return ctap::Status::OK;
}

}  // namespace

ctap::Status Authenticator::clientPin(const ctap::ClientPinRequest& request,
                                      util::Bytes& response) {
  response.clear();
  // pinUvAuthProtocol (key 0x01) is optional in CTAP 2.0: an omitted value is
  // parsed as 0 and must be treated as protocol 1 for every subcommand.
  const uint8_t protocol =
      request.pinUvAuthProtocol == 0 ? 1 : request.pinUvAuthProtocol;
  if (protocol != 1) {
    return ctap::Status::INVALID_PARAMETER;
  }

  switch (request.subCommand) {
    case 0x01: {  // getPINRetries -> {0x03: retries}
      uint8_t buffer[16];
      Writer writer(buffer, sizeof(buffer));
      if (!writer.beginMap(1) || !writer.writeUint(0x03) ||
          !writer.writeUint(store_.pinSet() ? store_.pinRetries() : 0)) {
        return ctap::Status::INVALID_PARAMETER;
      }
      const util::ByteSpan encoded = writer.result();
      response.assign(encoded.data, encoded.data + encoded.size);
      return ctap::Status::OK;
    }
    case 0x07: {  // getUVRetries (CTAP 2.1 probe from Windows) -> {0x03: 0}
      // This authenticator has no built-in UV method; UV is performed with a
      // PIN via the clientPIN commands. Report zero UV retries so clients fall
      // back to the PIN flow instead of aborting on INVALID_PARAMETER.
      uint8_t buffer[16];
      Writer writer(buffer, sizeof(buffer));
      if (!writer.beginMap(1) || !writer.writeUint(0x03) ||
          !writer.writeUint(0)) {
        return ctap::Status::INVALID_PARAMETER;
      }
      const util::ByteSpan encoded = writer.result();
      response.assign(encoded.data, encoded.data + encoded.size);
      return ctap::Status::OK;
    }
    case 0x02: {  // getKeyAgreement -> {0x01: COSE_Key}
      util::Bytes priv;
      util::SecureClearGuard clearPriv(priv);
      util::Bytes pub;
      // Protocol 1 requires a fresh key agreement key for every call.
      if (!crypto_.p256KeyPair(priv, pub) || priv.size() != 32 ||
          pub.size() != 65 || pub[0] != 0x04) {
        return ctap::Status::INVALID_PARAMETER;
      }
      util::secureClear(keyAgreementPriv_);
      keyAgreementPub_.clear();
      keyAgreementPriv_ = priv;
      keyAgreementPub_ = pub;

      uint8_t buffer[128];
      Writer writer(buffer, sizeof(buffer));
      if (!writer.beginMap(1) || !writer.writeUint(0x01) ||
          !cpWriteCosePublic(writer, cpSpan(pub))) {
        return ctap::Status::INVALID_PARAMETER;
      }
      const util::ByteSpan encoded = writer.result();
      response.assign(encoded.data, encoded.data + encoded.size);
      return ctap::Status::OK;
    }
    case 0x03:    // setPIN
    case 0x04:    // changePIN
    case 0x05:    // getPINToken
      break;      // All subcommands use the normalized protocol above.
    default:
      return ctap::Status::INVALID_PARAMETER;
  }

  // Mandatory-parameter and PIN-state checks come before decapsulation, as
  // specified for each subcommand.
  if (request.subCommand == 0x03) {
    if (request.keyAgreement.empty() || request.newPinEnvelope.empty() ||
        request.pinUvAuthParam.empty()) {
      return ctap::Status::MISSING_PARAMETER;
    }
    if (store_.pinSet()) {
      return ctap::Status::PIN_AUTH_INVALID;
    }
  } else if (request.subCommand == 0x04) {
    if (request.keyAgreement.empty() || request.newPinEnvelope.empty() ||
        request.pinHashEnvelope.empty() || request.pinUvAuthParam.empty()) {
      return ctap::Status::MISSING_PARAMETER;
    }
    if (!store_.pinSet()) {
      return ctap::Status::PIN_NOT_SET;
    }
    if (store_.pinBlocked()) {
      return ctap::Status::PIN_BLOCKED;
    }
  } else {
    if (request.keyAgreement.empty() || request.pinHashEnvelope.empty()) {
      return ctap::Status::MISSING_PARAMETER;
    }
    if (!store_.pinSet()) {
      return ctap::Status::PIN_NOT_SET;
    }
    if (store_.pinBlocked()) {
      return ctap::Status::PIN_BLOCKED;
    }
  }

  // PIN management changes the security state: require an on-device A press
  // even when the BLE peer is already bonded.
  ui::IdleGuard restoreIdle(ui_);
  const char* action = request.subCommand == 0x03
                           ? "Set PIN"
                           : (request.subCommand == 0x04 ? "Change PIN"
                                                         : "Get PIN token");
  const ui::UiResult confirmation =
      ui_.confirmRegistration(action, "confirm with A");
  if (confirmation == ui::UiResult::Timeout) {
    return ctap::Status::USER_ACTION_TIMEOUT;
  }
  if (confirmation != ui::UiResult::Approved) {
    return ctap::Status::OPERATION_DENIED;
  }

  util::Bytes shared;
  util::SecureClearGuard clearShared(shared);
  if (!cpDeriveSharedSecret(crypto_, cpSpan(keyAgreementPriv_),
                          cpSpan(request.keyAgreement), shared)) {
    return ctap::Status::INVALID_PARAMETER;
  }

  if (request.subCommand == 0x03) {
    if (!cpVerifyAuthenticate(crypto_, cpSpan(shared),
                            cpSpan(request.newPinEnvelope),
                            cpSpan(request.pinUvAuthParam))) {
      return ctap::Status::PIN_AUTH_INVALID;
    }
    util::Bytes padded;
    util::SecureClearGuard clearPadded(padded);
    if (!crypto_.aes256CbcDecrypt(cpSpan(shared), cpSpan(request.newPinEnvelope),
                                  padded)) {
      return ctap::Status::PIN_AUTH_INVALID;
    }
    util::Bytes pin;
    util::SecureClearGuard clearPin(pin);
    if (!cpUnpaddedPin(cpSpan(padded), pin)) {
      return ctap::Status::PIN_POLICY_VIOLATION;
    }
    return store_.setPin(cpSpan(pin)) ? ctap::Status::OK
                                      : ctap::Status::NOT_ALLOWED;
  }

  if (request.subCommand == 0x04) {
    util::Bytes message = request.newPinEnvelope;
    message.insert(message.end(), request.pinHashEnvelope.begin(),
                   request.pinHashEnvelope.end());
    if (!cpVerifyAuthenticate(crypto_, cpSpan(shared), cpSpan(message),
                            cpSpan(request.pinUvAuthParam))) {
      return ctap::Status::PIN_AUTH_INVALID;
    }

    util::Bytes currentHash;
    util::SecureClearGuard clearCurrentHash(currentHash);
    if (!crypto_.aes256CbcDecrypt(cpSpan(shared), cpSpan(request.pinHashEnvelope),
                                  currentHash) ||
        currentHash.size() != 16) {
      // A malformed ciphertext is a failed guess: consume one retry.
      const util::Bytes noMatch(kTokenSize, 0);
      store_.verifyPinHashPrefix(cpSpan(noMatch));
      return cpPinFailureStatus(store_);
    }
    if (!store_.verifyPinHashPrefix(cpSpan(currentHash))) {
      return cpPinFailureStatus(store_);
    }

    util::Bytes padded;
    util::SecureClearGuard clearPadded(padded);
    if (!crypto_.aes256CbcDecrypt(cpSpan(shared), cpSpan(request.newPinEnvelope),
                                  padded)) {
      return ctap::Status::PIN_AUTH_INVALID;
    }
    util::Bytes pin;
    util::SecureClearGuard clearPin(pin);
    if (!cpUnpaddedPin(cpSpan(padded), pin)) {
      return ctap::Status::PIN_POLICY_VIOLATION;
    }
    if (!store_.setPin(cpSpan(pin))) {
      return ctap::Status::NOT_ALLOWED;
    }
    // changePIN invalidates every previously issued token.
    util::secureClear(pinUvAuthToken_);
    return ctap::Status::OK;
  }

  // getPINToken (0x05): request carries pinHashEnc under key 0x06. The CTAP
  // 2.0 subcommand has no pinUvAuthParam field; a present one is ignored.
  util::Bytes currentHash;
  util::SecureClearGuard clearCurrentHash(currentHash);
  if (!crypto_.aes256CbcDecrypt(cpSpan(shared), cpSpan(request.pinHashEnvelope),
                                currentHash) ||
      currentHash.size() != 16) {
    const util::Bytes noMatch(kTokenSize, 0);
    store_.verifyPinHashPrefix(cpSpan(noMatch));
    return cpPinFailureStatus(store_);
  }
  if (!store_.verifyPinHashPrefix(cpSpan(currentHash))) {
    return cpPinFailureStatus(store_);
  }

  util::Bytes token = crypto_.random(kTokenSize);
  util::SecureClearGuard clearToken(token);
  if (token.size() != kTokenSize) {
    return ctap::Status::NOT_ALLOWED;
  }
  util::Bytes encryptedToken;
  if (!crypto_.aes256CbcEncrypt(cpSpan(shared), cpSpan(token), encryptedToken)) {
    return ctap::Status::NOT_ALLOWED;
  }
  pinUvAuthToken_ = token;
  pinUvTokenAtMs_ = nowMs();
  return cpEncodeResponse(0x02, cpSpan(encryptedToken), response);
}

}  // namespace fido2
