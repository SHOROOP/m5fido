#include "Ctap.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "../cbor/Cbor.h"
#include "../fido2/Authenticator.h"

namespace fido2 {
namespace {

using cbor::Type;
using cbor::Writer;

// authenticatorData flags. UV is asserted only after a valid pinUvAuthToken;
// ED is never set by this authenticator.
constexpr uint8_t kFlagUp = 0x01;
constexpr uint8_t kFlagUv = 0x04;
constexpr uint8_t kFlagAt = 0x40;

// Same project-unique AAGUID announced by authenticatorGetInfo.
const uint8_t kAaguid[16] = {0x6D, 0x35, 0x53, 0x54, 0x49, 0x43, 0x4B, 0x2D,
                             0x46, 0x49, 0x44, 0x4F, 0x32, 0x42, 0x4C, 0x45};

util::ByteSpan spanOf(const util::Bytes& bytes) {
  return util::ByteSpan(bytes.data(), bytes.size());
}

util::ByteSpan spanOf(const std::string& text) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text.data()),
                        text.size());
}

util::ByteSpan ascii(const char* text) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text),
                        std::strlen(text));
}

// COSE_Key for a P-256 public key in uncompressed form (0x04 || X || Y).
bool writeCoseKey(Writer& writer, util::ByteSpan publicKey) {
  if (publicKey.size != 65 || publicKey.data == nullptr ||
      publicKey.data[0] != 0x04) {
    return false;
  }
  return writer.beginMap(5) &&
         writer.writeUint(1) && writer.writeUint(2) &&        // kty: EC2
         writer.writeUint(3) && writer.writeInt(-7) &&        // alg: ES256
         writer.writeInt(-1) && writer.writeUint(1) &&        // crv: P-256
         writer.writeInt(-2) &&
         writer.writeBytes(util::ByteSpan(publicKey.data + 1, 32)) &&
         writer.writeInt(-3) &&
         writer.writeBytes(util::ByteSpan(publicKey.data + 33, 32));
}

}  // namespace

ctap::Status Authenticator::makeCredential(
    const ctap::MakeCredentialRequest& request, util::Bytes& response) {
  response.clear();
  ui::IdleGuard restoreIdle(ui_);

  if (request.clientDataHash.size() != ctap::kClientDataHashSize ||
      request.rpId.empty()) {
    return ctap::Status::INVALID_PARAMETER;
  }

  bool uvVerified = false;
  const ctap::Status uvStatus =
      checkPinUvAuth(request.pinUvAuthParam, request.pinUvAuthProtocol,
                     spanOf(request.clientDataHash), request.uv, uvVerified);
  if (uvStatus != ctap::Status::OK) {
    return uvStatus;
  }

  // Only ES256 is implemented. An empty list means the CTAP default (ES256);
  // any explicit list that omits -7 cannot be honoured.
  if (!request.algorithms.empty()) {
    bool haveEs256 = false;
    for (size_t i = 0; i < request.algorithms.size(); ++i) {
      if (request.algorithms[i] == -7) {
        haveEs256 = true;
        break;
      }
    }
    if (!haveEs256) {
      return ctap::Status::UNSUPPORTED_ALGORITHM;
    }
  }

  const util::Bytes rpIdHash = crypto_.sha256(spanOf(request.rpId));
  if (rpIdHash.size() != 32) {
    return ctap::Status::INVALID_PARAMETER;
  }

  const ui::UiResult confirmation =
      ui_.confirmRegistration(request.rpId, request.userName);
  if (confirmation == ui::UiResult::Timeout) {
    return ctap::Status::USER_ACTION_TIMEOUT;
  }
  if (confirmation == ui::UiResult::Canceled) {
    return ctap::Status::KEEPALIVE_CANCEL;
  }
  if (confirmation != ui::UiResult::Approved) {
    return ctap::Status::OPERATION_DENIED;
  }

  // Exclusion is disclosed only after user presence. RP-scoped IDs from another
  // RP do not exclude a credential here, and malformed IDs are ignored.
  for (size_t i = 0; i < request.excludeList.size(); ++i) {
    util::Bytes excludedKey;
    util::SecureClearGuard clearExcludedKey(excludedKey);
    if (store_.unwrapCredentialId(spanOf(request.excludeList[i]),
                                  spanOf(rpIdHash), excludedKey)) {
      return ctap::Status::CREDENTIAL_EXCLUDED;
    }
  }

  const ctap::Status tokenStatus = ensureFreshPinUvToken(uvVerified);
  if (tokenStatus != ctap::Status::OK) {
    return tokenStatus;
  }

  util::Bytes privateKey;
  util::SecureClearGuard clearPrivateKey(privateKey);
  util::Bytes publicKey;
  if (!crypto_.p256KeyPair(privateKey, publicKey) || privateKey.size() != 32 ||
      publicKey.size() != 65 || publicKey[0] != 0x04) {
    return ctap::Status::INVALID_PARAMETER;
  }

  const util::Bytes credentialId =
      store_.makeCredentialId(spanOf(privateKey), spanOf(rpIdHash));
  if (credentialId.empty() ||
      credentialId.size() > ctap::kMaxCredentialIdLength) {
    return ctap::Status::INVALID_PARAMETER;
  }

  // authenticatorData: rpIdHash || flags || signCount || aaguid ||
  // credIdLen || credId || COSE_Key.
  util::Bytes authData;
  authData.insert(authData.end(), rpIdHash.begin(), rpIdHash.end());
  // request.uv alone is only a client request; the UV bit is set strictly from
  // the verified pinUvAuthToken state produced above.
  const uint8_t flags =
      kFlagUp | kFlagAt | (uvVerified ? kFlagUv : 0);
  authData.push_back(flags);
  authData.insert(authData.end(), 4, 0);  // New credentials start at count 0.
  authData.insert(authData.end(), kAaguid, kAaguid + sizeof(kAaguid));
  authData.push_back(static_cast<uint8_t>(credentialId.size() >> 8));
  authData.push_back(static_cast<uint8_t>(credentialId.size() & 0xFF));
  authData.insert(authData.end(), credentialId.begin(), credentialId.end());

  uint8_t coseBuffer[128];
  Writer coseWriter(coseBuffer, sizeof(coseBuffer));
  if (!writeCoseKey(coseWriter, spanOf(publicKey))) {
    return ctap::Status::INVALID_PARAMETER;
  }
  const util::ByteSpan cose = coseWriter.result();
  authData.insert(authData.end(), cose.data, cose.data + cose.size);

  // The attestation signature covers authenticatorData || clientDataHash.
  util::Bytes signedData = authData;
  signedData.insert(signedData.end(), request.clientDataHash.begin(),
                    request.clientDataHash.end());
  const util::Bytes hash = crypto_.sha256(spanOf(signedData));
  if (hash.size() != 32) {
    return ctap::Status::INVALID_PARAMETER;
  }
  util::Bytes signature;
  if (!crypto_.ecdsaSignP256(spanOf(privateKey), spanOf(hash), signature) ||
      signature.empty()) {
    return ctap::Status::INVALID_PARAMETER;
  }

  // Self-attestation: no x5c and no ecdaaKeyId are included.
  uint8_t responseBuffer[1024];
  Writer writer(responseBuffer, sizeof(responseBuffer));
  if (!writer.beginMap(3) || !writer.writeUint(0x01) ||
      !writer.writeText(ascii("packed")) || !writer.writeUint(0x02) ||
      !writer.writeBytes(spanOf(authData)) || !writer.writeUint(0x03) ||
      !writer.beginMap(2) || !writer.writeText(ascii("alg")) ||
      !writer.writeInt(-7) || !writer.writeText(ascii("sig")) ||
      !writer.writeBytes(spanOf(signature))) {
    return ctap::Status::INVALID_PARAMETER;
  }

  const util::ByteSpan encoded = writer.result();

  // Persist every credential as discoverable, even when the client did not
  // request rk. Windows issues getAssertion without allowList on some sites;
  // without a resident record such a request cannot be satisfied. Save only
  // after the whole response is built so a late failure leaves no ghost record.
  uint32_t existing = 0;
  if (!store_.count(existing)) {
    return ctap::Status::NOT_ALLOWED;
  }
  if (existing >= storage::CredentialStore::kMaxCredentials) {
    return ctap::Status::KEY_STORE_FULL;
  }
  storage::CredentialRecord record;
  util::SecureClearGuard clearRecordKey(record.privateKey);
  record.credentialId = credentialId;
  record.privateKey = privateKey;
  record.rpId = request.rpId;
  record.userName = request.userName;
  record.userDisplayName = request.userDisplayName;
  record.userId = request.userId;
  record.signCount = 0;
  record.discoverable = true;
  if (!store_.save(record)) {
    return ctap::Status::NOT_ALLOWED;
  }

  response.assign(encoded.data, encoded.data + encoded.size);
  return ctap::Status::OK;
}

}  // namespace fido2
