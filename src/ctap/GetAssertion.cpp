#include "Ctap.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "../cbor/Cbor.h"
#include "../fido2/Authenticator.h"

namespace fido2 {
namespace {

using cbor::Writer;

// Assertion authenticatorData carries user presence only. UV is not asserted
// until Task 9 validates a PIN/UV token, and AT never appears outside an
// attestation object.
constexpr uint8_t kAssertionFlagUp = 0x01;

util::ByteSpan assertionSpanOf(const util::Bytes& bytes) {
  return util::ByteSpan(bytes.data(), bytes.size());
}

util::ByteSpan assertionSpanOf(const std::string& text) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text.data()),
                        text.size());
}

util::ByteSpan assertionAscii(const char* text) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text),
                        std::strlen(text));
}

// Credential IDs are binary; std::string is used only as a map key here.
std::string counterKey(const util::Bytes& credentialId) {
  return std::string(credentialId.begin(), credentialId.end());
}

}  // namespace

ctap::Status Authenticator::getAssertion(
    const ctap::GetAssertionRequest& request, util::Bytes& response) {
  response.clear();

  // Every new command starts a fresh getNextAssertion sequence. A previous
  // CANCEL stops affecting us once a new assertion request arrives.
  pendingAssertions_.clear();
  pendingIndex_ = 0;
  canceled_ = false;

  if (request.clientDataHash.size() != ctap::kClientDataHashSize ||
      request.rpId.empty()) {
    return ctap::Status::INVALID_PARAMETER;
  }

  const util::Bytes rpIdHash = crypto_.sha256(assertionSpanOf(request.rpId));
  if (rpIdHash.size() != 32) {
    return ctap::Status::INVALID_PARAMETER;
  }

  if (!request.allowList.empty()) {
    // Every allowList ID is unwrapped against SHA-256(rpId): malformed IDs and
    // IDs minted for a different RP are silently ignored. Credentials may be
    // resident (a stored record supplies user info and signCount) or entirely
    // self-contained (only the RP-bound ID carries the private key).
    for (size_t i = 0; i < request.allowList.size(); ++i) {
      const util::Bytes& id = request.allowList[i];
      util::Bytes privateKey;
      if (!store_.unwrapCredentialId(assertionSpanOf(id),
                                     assertionSpanOf(rpIdHash),
                                     privateKey) ||
          privateKey.size() != 32) {
        continue;
      }

      bool duplicate = false;
      for (size_t j = 0; j < pendingAssertions_.size(); ++j) {
        if (pendingAssertions_[j].credentialId == id) {
          duplicate = true;
          break;
        }
      }
      if (duplicate) {
        continue;
      }

      PendingAssertion candidate;
      candidate.rpId = request.rpId;
      candidate.rpIdHash = rpIdHash;
      candidate.clientDataHash = request.clientDataHash;
      candidate.credentialId = id;
      candidate.privateKey = privateKey;

      storage::CredentialRecord record;
      if (store_.loadByCredentialId(assertionSpanOf(id), record) &&
          record.rpId == request.rpId && record.privateKey.size() == 32) {
        candidate.privateKey = record.privateKey;
        candidate.userId = record.userId;
        candidate.userName = record.userName;
        candidate.userDisplayName = record.userDisplayName;
        candidate.signCount = record.signCount;
        candidate.discoverable = record.discoverable;
        candidate.persisted = true;
      } else {
        const std::map<std::string, uint32_t>::const_iterator it =
            nonResidentCounters_.find(counterKey(id));
        if (it != nonResidentCounters_.end()) {
          candidate.signCount = it->second;
        }
      }
      pendingAssertions_.push_back(candidate);
    }
    if (pendingAssertions_.empty()) {
      return ctap::Status::INVALID_CREDENTIAL;
    }
  } else {
    // Resident lookup is by RP ID. findByRpId() does not filter on
    // discoverable, so do it here: non-resident records are not selectable.
    std::vector<storage::CredentialRecord> records;
    if (!store_.findByRpId(request.rpId, records)) {
      return ctap::Status::NO_CREDENTIALS;
    }
    for (size_t i = 0; i < records.size(); ++i) {
      const storage::CredentialRecord& record = records[i];
      if (!record.discoverable || record.privateKey.size() != 32) {
        continue;
      }
      PendingAssertion candidate;
      candidate.rpId = request.rpId;
      candidate.rpIdHash = rpIdHash;
      candidate.clientDataHash = request.clientDataHash;
      candidate.credentialId = record.credentialId;
      candidate.privateKey = record.privateKey;
      candidate.userId = record.userId;
      candidate.userName = record.userName;
      candidate.userDisplayName = record.userDisplayName;
      candidate.signCount = record.signCount;
      candidate.discoverable = true;
      candidate.persisted = true;
      pendingAssertions_.push_back(candidate);
    }
    if (pendingAssertions_.empty()) {
      return ctap::Status::NO_CREDENTIALS;
    }
  }

  // Multiple accounts for one RP are enumerated through getNextAssertion.
  // Let the UI present the choice once and put the selected account first;
  // every issued response reports how many assertions follow.
  const size_t total = pendingAssertions_.size();
  if (total > 1) {
    std::vector<std::string> names;
    for (size_t i = 0; i < total; ++i) {
      names.push_back(pendingAssertions_[i].userName.empty()
                          ? std::string("user")
                          : pendingAssertions_[i].userName);
    }
    const int selection = ui_.selectAccount(names);
    if (selection > 0 && static_cast<size_t>(selection) < total) {
      std::rotate(pendingAssertions_.begin(),
                  pendingAssertions_.begin() + selection,
                  pendingAssertions_.end());
    }
  }

  const ctap::Status status = issuePendingAssertion(0, response);
  if (status == ctap::Status::OK) {
    pendingIndex_ = 1;
  }
  return status;
}

ctap::Status Authenticator::getNextAssertion(util::Bytes& response) {
  response.clear();
  if (canceled_ || pendingIndex_ >= pendingAssertions_.size()) {
    return ctap::Status::NOT_ALLOWED;
  }

  const ctap::Status status = issuePendingAssertion(pendingIndex_, response);
  if (status == ctap::Status::OK) {
    ++pendingIndex_;
  }
  return status;
}

ctap::Status Authenticator::issuePendingAssertion(size_t index,
                                                  util::Bytes& response) {
  response.clear();
  if (index >= pendingAssertions_.size()) {
    return ctap::Status::NOT_ALLOWED;
  }
  const PendingAssertion& candidate = pendingAssertions_[index];

  // Each assertion needs its own explicit approval, including every
  // getNextAssertion issuance. A denial ends the pending sequence.
  const ui::UiResult confirmation =
      ui_.confirmAuthentication(candidate.rpId, candidate.userName);
  if (confirmation == ui::UiResult::Timeout ||
      confirmation != ui::UiResult::Approved) {
    pendingAssertions_.clear();
    pendingIndex_ = 0;
    return confirmation == ui::UiResult::Timeout
               ? ctap::Status::USER_ACTION_TIMEOUT
               : ctap::Status::OPERATION_DENIED;
  }

  const uint32_t nextCount = candidate.signCount == 0xFFFFFFFFu
                                 ? candidate.signCount
                                 : candidate.signCount + 1;
  if (candidate.persisted) {
    if (!store_.updateSignCount(assertionSpanOf(candidate.credentialId),
                                nextCount)) {
      pendingAssertions_.clear();
      pendingIndex_ = 0;
      return ctap::Status::INVALID_PARAMETER;
    }
  } else {
    // Volatile counter for a self-contained (non-resident) credential ID.
    nonResidentCounters_[counterKey(candidate.credentialId)] = nextCount;
  }

  // authenticatorData: rpIdHash || flags || signCount (big-endian). No
  // attested credential data is part of an assertion.
  util::Bytes authData;
  authData.reserve(37);
  authData.insert(authData.end(), candidate.rpIdHash.begin(),
                  candidate.rpIdHash.end());
  authData.push_back(kAssertionFlagUp);
  authData.push_back(static_cast<uint8_t>(nextCount >> 24));
  authData.push_back(static_cast<uint8_t>(nextCount >> 16));
  authData.push_back(static_cast<uint8_t>(nextCount >> 8));
  authData.push_back(static_cast<uint8_t>(nextCount));

  util::Bytes signedData = authData;
  signedData.insert(signedData.end(), candidate.clientDataHash.begin(),
                    candidate.clientDataHash.end());
  const util::Bytes hash = crypto_.sha256(assertionSpanOf(signedData));
  if (hash.size() != 32) {
    return ctap::Status::INVALID_PARAMETER;
  }
  util::Bytes signature;
  if (!crypto_.ecdsaSignP256(assertionSpanOf(candidate.privateKey),
                             assertionSpanOf(hash), signature) ||
      signature.empty()) {
    return ctap::Status::INVALID_PARAMETER;
  }

  const bool multiple = pendingAssertions_.size() > 1;
  size_t fields = 3;  // credential, authData, signature
  if (candidate.discoverable) {
    ++fields;
  }
  if (multiple) {
    fields += 2;  // numberOfCredentials, userSelected
  }

  uint8_t buffer[1024];
  Writer writer(buffer, sizeof(buffer));
  if (!writer.beginMap(fields) || !writer.writeUint(0x01) ||
      !writer.beginMap(2) || !writer.writeText(assertionAscii("id")) ||
      !writer.writeBytes(assertionSpanOf(candidate.credentialId)) ||
      !writer.writeText(assertionAscii("type")) ||
      !writer.writeText(assertionAscii("public-key")) ||
      !writer.writeUint(0x02) ||
      !writer.writeBytes(assertionSpanOf(authData)) ||
      !writer.writeUint(0x03) ||
      !writer.writeBytes(assertionSpanOf(signature))) {
    return ctap::Status::INVALID_PARAMETER;
  }

  // CTAP 2.0 key 0x04: the user entity is only available for discoverable
  // credentials (or when a stored record supplied the user information).
  if (candidate.discoverable) {
    size_t userFields = 1;  // "id" is mandatory.
    if (!candidate.userName.empty()) {
      ++userFields;
    }
    if (!candidate.userDisplayName.empty()) {
      ++userFields;
    }
    if (!writer.writeUint(0x04) || !writer.beginMap(userFields) ||
        !writer.writeText(assertionAscii("id")) ||
        !writer.writeBytes(assertionSpanOf(candidate.userId))) {
      return ctap::Status::INVALID_PARAMETER;
    }
    if (!candidate.userName.empty() &&
        (!writer.writeText(assertionAscii("name")) ||
         !writer.writeText(assertionSpanOf(candidate.userName)))) {
      return ctap::Status::INVALID_PARAMETER;
    }
    if (!candidate.userDisplayName.empty() &&
        (!writer.writeText(assertionAscii("displayName")) ||
         !writer.writeText(assertionSpanOf(candidate.userDisplayName)))) {
      return ctap::Status::INVALID_PARAMETER;
    }
  }

  if (multiple &&
      (!writer.writeUint(0x05) ||
       !writer.writeUint(pendingAssertions_.size()) ||
       !writer.writeUint(0x06) || !writer.writeBool(true))) {
    return ctap::Status::INVALID_PARAMETER;
  }

  const util::ByteSpan encoded = writer.result();
  response.assign(encoded.data, encoded.data + encoded.size);
  return ctap::Status::OK;
}

}  // namespace fido2
