#include "Ctap.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../cbor/Cbor.h"
#include "../fido2/Authenticator.h"
#include "../ui/M5Ui.h"

namespace fido2 {
namespace {

using cbor::Writer;

// Assertion authenticatorData carries user presence and, when a valid PIN/UV
// token was supplied, user verification. AT never appears in an assertion.
constexpr uint8_t kAssertionFlagUp = 0x01;
constexpr uint8_t kAssertionFlagUv = 0x04;

util::ByteSpan assertionSpanOf(const util::Bytes& bytes) {
  return util::ByteSpan(bytes.data(), bytes.size());
}

// Two lowercase hex bytes, enough to tell same-named accounts apart on screen.
std::string userIdSuffix(const util::Bytes& userId) {
  static const char kHex[] = "0123456789abcdef";
  std::string suffix;
  for (size_t i = 0; i < userId.size() && i < 2; ++i) {
    suffix.push_back(kHex[(userId[i] >> 4) & 0x0F]);
    suffix.push_back(kHex[userId[i] & 0x0F]);
  }
  return suffix;
}

util::ByteSpan assertionSpanOf(const std::string& text) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text.data()),
                        text.size());
}

util::ByteSpan assertionAscii(const char* text) {
  return util::ByteSpan(reinterpret_cast<const uint8_t*>(text),
                        std::strlen(text));
}

}  // namespace

ctap::Status Authenticator::getAssertion(
    const ctap::GetAssertionRequest& request, util::Bytes& response) {
  response.clear();
  ui::IdleGuard restoreIdle(ui_);

  // A new command discards the previous pending sequence before any validation
  // can fail. Otherwise a rejected re-auth could leave stale assertions that a
  // later getNextAssertion would still emit with the old (verified) UV state.
  // Only volatile sequence state is cleared: credentials and counters survive.
  clearPendingAssertions();
  pinUvVerified_ = false;
  canceled_ = false;
  pendingRequirePresence_ = request.up;

  if (request.clientDataHash.size() != ctap::kClientDataHashSize ||
      request.rpId.empty()) {
    return ctap::Status::INVALID_PARAMETER;
  }

  bool uvVerified = false;
  const ctap::Status uvStatus =
      checkPinUvAuth(request.pinUvAuthParam, request.pinUvAuthProtocol,
                     assertionSpanOf(request.clientDataHash), request.uv,
                     uvVerified);
  if (uvStatus != ctap::Status::OK) {
    return uvStatus;
  }

  // The sequence was reset at entry; only the freshly validated UV result is
  // applied to the assertions that are about to be queued.
  pinUvVerified_ = uvVerified;

  const util::Bytes rpIdHash = crypto_.sha256(assertionSpanOf(request.rpId));
  if (rpIdHash.size() != 32) {
    return ctap::Status::INVALID_PARAMETER;
  }

  if (!request.allowList.empty()) {
    // Every allowList ID is unwrapped against SHA-256(rpId): malformed IDs and
    // IDs minted for a different RP are silently ignored. Credentials may be
    // resident (a stored record supplies user info and signCount) or entirely
    // self-contained (only the RP-bound ID carries the private key).
    std::vector<storage::CredentialRecord> storedRecords;
    bool storedReadFailed = false;
    if (!store_.loadRecords(storedRecords, storedReadFailed)) {
      return ctap::Status::NOT_ALLOWED;
    }
    const auto clearStoredRecords = [&storedRecords]() {
      for (storage::CredentialRecord& stored : storedRecords) {
        util::secureClear(stored.privateKey);
      }
      storedRecords.clear();
    };
    for (size_t i = 0; i < request.allowList.size(); ++i) {
      const util::Bytes& id = request.allowList[i];
      util::Bytes privateKey;
      util::SecureClearGuard clearPrivateKey(privateKey);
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
      util::SecureClearGuard clearCandidate(candidate.privateKey);
      candidate.rpId = request.rpId;
      candidate.rpIdHash = rpIdHash;
      candidate.clientDataHash = request.clientDataHash;
      candidate.credentialId = id;
      candidate.privateKey = privateKey;

      const storage::CredentialRecord* record = nullptr;
      for (const storage::CredentialRecord& stored : storedRecords) {
        if (stored.credentialId == id) {
          record = &stored;
          break;
        }
      }
      if (record != nullptr && record->rpId == request.rpId &&
          record->privateKey.size() == 32) {
        candidate.privateKey = record->privateKey;
        candidate.userId = record->userId;
        candidate.userName = record->userName;
        candidate.userDisplayName = record->userDisplayName;
        candidate.signCount = record->signCount;
        candidate.discoverable = record->discoverable;
        candidate.persisted = true;
      } else if (record == nullptr && storedReadFailed) {
        clearPendingAssertions();
        clearStoredRecords();
        return ctap::Status::NOT_ALLOWED;
      } else if (!store_.loadLegacySignCount(assertionSpanOf(id),
                                             candidate.signCount)) {
        clearPendingAssertions();
        clearStoredRecords();
        return ctap::Status::NOT_ALLOWED;
      }
      pendingAssertions_.push_back(candidate);
    }
    clearStoredRecords();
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
      util::SecureClearGuard clearCandidate(candidate.privateKey);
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
    for (size_t i = 0; i < records.size(); ++i) {
      util::secureClear(records[i].privateKey);
    }
    if (pendingAssertions_.empty()) {
      return ctap::Status::NO_CREDENTIALS;
    }
  }

  // Multiple accounts for one RP are offered to the user once. Only an explicit
  // in-range choice issues an assertion: telling the host that more assertions
  // follow would make it call getNextAssertion for every other account and ask
  // for another button press each time. Any invalid result ends the command.
  const size_t total = pendingAssertions_.size();
  if (total > 1 && !pendingRequirePresence_) {
    // A silent probe must not show any UI, including the account picker. Keep
    // one candidate; the client discards this response anyway.
    wipePendingAssertionsFrom(1);
    pendingAssertions_.resize(1);
  } else if (total > 1) {
    std::vector<std::string> names;
    for (size_t i = 0; i < total; ++i) {
      const PendingAssertion& candidate = pendingAssertions_[i];
      const std::string& label = !candidate.userDisplayName.empty()
                                     ? candidate.userDisplayName
                                     : candidate.userName;
      names.push_back(label.empty() ? std::string("user") : label);
    }
    bool collision = false;
    for (size_t i = 0; i < total && !collision; ++i) {
      for (size_t j = 0; j < i; ++j) {
        if (names[i] == names[j]) {
          collision = true;
          break;
        }
      }
    }
    if (collision) {
      for (size_t i = 0; i < total; ++i) {
        names[i] += " #" + userIdSuffix(pendingAssertions_[i].userId);
      }
    }
    const int selection = ui_.selectAccount(names);
    if (selection < 0) {
      // No choice ends the operation at the picker; none may fall through to
      // the follow-up approval prompt.
      ctap::Status status = ctap::Status::OPERATION_DENIED;
      if (selection == ui::M5Ui::kAccountCanceled) {
        status = ctap::Status::KEEPALIVE_CANCEL;
      } else if (selection == ui::M5Ui::kAccountTimeout) {
        status = ctap::Status::USER_ACTION_TIMEOUT;
      }
      clearPendingAssertions();
      return status;
    }
    if (static_cast<size_t>(selection) < total) {
      // Any in-range return is an actual selection (0 means the first listed
      // account); an out-of-range return is not a choice.
      pendingUserSelected_ = true;
      if (selection > 0) {
        std::rotate(pendingAssertions_.begin(),
                    pendingAssertions_.begin() + selection,
                    pendingAssertions_.end());
      }
      wipePendingAssertionsFrom(1);
      pendingAssertions_.resize(1);
    } else {
      clearPendingAssertions();
      return ctap::Status::OPERATION_DENIED;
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
  ui::IdleGuard restoreIdle(ui_);
  if (canceled_ || pendingIndex_ >= pendingAssertions_.size()) {
    return ctap::Status::NOT_ALLOWED;
  }
  if (pinUvVerified_ && !pinUvTokenValid()) {
    // An expired token must not back a UV claim: drop the whole sequence
    // instead of downgrading to UP.
    util::secureClear(pinUvAuthToken_);
    pinUvVerified_ = false;
    clearPendingAssertions();
    return ctap::Status::PIN_AUTH_INVALID;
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
  ctap::Status status = ctap::Status::NOT_ALLOWED;
  util::Bytes encodedResponse;

  // Single-exit path: every failure clears the pending sequence so no stale
  // candidate can be reissued by a later getNextAssertion.
  do {
    if (index >= pendingAssertions_.size()) {
      break;
    }
    status = ctap::Status::INVALID_PARAMETER;
    const PendingAssertion& candidate = pendingAssertions_[index];

    // A real authentication needs an explicit approval. A silent probe
    // (up=false) is exempt: it exists only so the host can learn whether the
    // credential is recognized, and the response is discarded by the client.
    if (pendingRequirePresence_) {
      const ui::UiResult confirmation =
          ui_.confirmAuthentication(candidate.rpId, candidate.userName);
      if (confirmation == ui::UiResult::Timeout) {
        status = ctap::Status::USER_ACTION_TIMEOUT;
        break;
      }
      if (confirmation == ui::UiResult::Canceled) {
        status = ctap::Status::KEEPALIVE_CANCEL;
        break;
      }
      if (confirmation != ui::UiResult::Approved) {
        status = ctap::Status::OPERATION_DENIED;
        break;
      }
    }
    const ctap::Status tokenStatus = ensureFreshPinUvToken(pinUvVerified_);
    if (tokenStatus != ctap::Status::OK) {
      status = tokenStatus;
      break;
    }

    const uint32_t nextCount = candidate.signCount == 0xFFFFFFFFu
                                   ? candidate.signCount
                                   : candidate.signCount + 1;

    // authenticatorData: rpIdHash || flags || signCount (big-endian). No
    // attested credential data is part of an assertion. The counter is not
    // committed yet: all fallible work below must succeed first.
    util::Bytes authData;
    authData.reserve(37);
    authData.insert(authData.end(), candidate.rpIdHash.begin(),
                    candidate.rpIdHash.end());
    authData.push_back((pendingRequirePresence_ ? kAssertionFlagUp : 0) |
                       (pinUvVerified_ ? kAssertionFlagUv : 0));
    authData.push_back(static_cast<uint8_t>(nextCount >> 24));
    authData.push_back(static_cast<uint8_t>(nextCount >> 16));
    authData.push_back(static_cast<uint8_t>(nextCount >> 8));
    authData.push_back(static_cast<uint8_t>(nextCount));

    util::Bytes signedData = authData;
    signedData.insert(signedData.end(), candidate.clientDataHash.begin(),
                      candidate.clientDataHash.end());
    const util::Bytes hash = crypto_.sha256(assertionSpanOf(signedData));
    if (hash.size() != 32) {
      break;
    }
    util::Bytes signature;
    if (!crypto_.ecdsaSignP256(assertionSpanOf(candidate.privateKey),
                               assertionSpanOf(hash), signature) ||
        signature.empty()) {
      break;
    }

    const bool multiple = pendingAssertions_.size() > 1;
    // A real UI choice remains reportable even after the candidate list has
    // been narrowed to the selected credential.
    const bool userSelected = pendingUserSelected_;
    size_t fields = 3;  // credential, authData, signature
    if (candidate.discoverable) {
      ++fields;
    }
    if (multiple) {
      ++fields;  // numberOfCredentials
    }
    if (userSelected) {
      ++fields;  // userSelected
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
      break;
    }

    // CTAP 2.0 key 0x04: user id is available for discoverable credentials;
    // identifiable name fields require actual user verification.
    if (candidate.discoverable) {
      size_t userFields = 1;  // "id" is mandatory.
      if (pinUvVerified_ && !candidate.userName.empty()) {
        ++userFields;
      }
      if (pinUvVerified_ && !candidate.userDisplayName.empty()) {
        ++userFields;
      }
      if (!writer.writeUint(0x04) || !writer.beginMap(userFields) ||
          !writer.writeText(assertionAscii("id")) ||
          !writer.writeBytes(assertionSpanOf(candidate.userId))) {
        break;
      }
      if (pinUvVerified_ && !candidate.userName.empty() &&
          (!writer.writeText(assertionAscii("name")) ||
           !writer.writeText(assertionSpanOf(candidate.userName)))) {
        break;
      }
      if (pinUvVerified_ && !candidate.userDisplayName.empty() &&
          (!writer.writeText(assertionAscii("displayName")) ||
           !writer.writeText(assertionSpanOf(candidate.userDisplayName)))) {
        break;
      }
    }

    if (multiple &&
        (!writer.writeUint(0x05) ||
         !writer.writeUint(pendingAssertions_.size()))) {
      break;
    }
    // userSelected is emitted only when the UI reported a real selection;
    // with no choice key 0x06 is omitted rather than asserting a falsehood.
    if (userSelected &&
        (!writer.writeUint(0x06) || !writer.writeBool(true))) {
      break;
    }

    const util::ByteSpan encoded = writer.result();
    encodedResponse.assign(encoded.data, encoded.data + encoded.size);

    // Commit the counter last for a real assertion: a late failure must not
    // consume a counter, and discarded silent probes must not write to NVS.
    if (pendingRequirePresence_) {
      if (candidate.persisted) {
        if (!store_.updateSignCount(assertionSpanOf(candidate.credentialId),
                                    nextCount)) {
          status = ctap::Status::NOT_ALLOWED;
          break;
        }
      } else if (!store_.updateLegacySignCount(
                     assertionSpanOf(candidate.credentialId), nextCount)) {
        status = ctap::Status::NOT_ALLOWED;
        break;
      }
    }
    status = ctap::Status::OK;
  } while (false);

  if (status != ctap::Status::OK) {
    clearPendingAssertions();
    response.clear();
    return status;
  }
  response = encodedResponse;
  return ctap::Status::OK;
}

}  // namespace fido2
