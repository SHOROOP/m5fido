#include "Authenticator.h"

#include <cstddef>
#include <cstdint>

namespace fido2 {
namespace {

util::ByteSpan authSpanOf(const util::Bytes& bytes) {
  return util::ByteSpan(bytes.data(), bytes.size());
}

// Compare fixed-size authenticators without an early exit on mismatch.
bool authConstantTimeEqual(util::ByteSpan left, util::ByteSpan right) {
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

}  // namespace

bool Authenticator::verifyPinUvAuthParam(util::ByteSpan param,
                                         util::ByteSpan clientDataHash) {
  // PIN/UV auth protocol 1 authenticates the client data hash with the token
  // itself and truncates HMAC-SHA-256 to its first 16 bytes.
  if (param.size != 16 || param.data == nullptr ||
      pinUvAuthToken_.size() != 16) {
    return false;
  }
  const util::Bytes mac =
      crypto_.hmacSha256(authSpanOf(pinUvAuthToken_), clientDataHash);
  if (mac.size() < 16) {
    return false;
  }
  return authConstantTimeEqual(param, util::ByteSpan(mac.data(), 16));
}

ctap::Status Authenticator::checkPinUvAuth(const util::Bytes& param,
                                            uint8_t protocol,
                                            util::ByteSpan clientDataHash,
                                            bool uvRequested, bool& verified) {
  verified = false;
  // Backwards compatibility with the pre-PIN behaviour: without a PIN set, a
  // client-supplied pinUvAuthParam is ignored and UV is never asserted.
  if (!store_.pinSet()) {
    return ctap::Status::OK;
  }
  if (param.empty()) {
    return uvRequested ? ctap::Status::PIN_REQUIRED : ctap::Status::OK;
  }
  // 0 means the CTAP 2.0 default (protocol 1); any other value is unsupported.
  if (protocol != 0 && protocol != 1) {
    return ctap::Status::INVALID_PARAMETER;
  }
  if (!verifyPinUvAuthParam(authSpanOf(param), clientDataHash)) {
    return ctap::Status::PIN_AUTH_INVALID;
  }
  verified = true;
  return ctap::Status::OK;
}

ctap::Status Authenticator::selection(util::Bytes& response) {
  ui_.showStatus("Select device");
  response.clear();
  return ctap::Status::OK;
}

ctap::Status Authenticator::reset() {
  ui::IdleGuard restoreIdle(ui_);
  const ui::UiResult confirmation = ui_.confirmRegistration(
      "factory reset", "erase all credentials and PIN");
  if (confirmation == ui::UiResult::Timeout) {
    return ctap::Status::USER_ACTION_TIMEOUT;
  }
  if (confirmation != ui::UiResult::Approved) {
    return ctap::Status::OPERATION_DENIED;
  }

  // init() generates a fresh device secret so old self-contained credential
  // IDs cannot be unwrapped after the reset.
  if (!store_.factoryReset() || !store_.init()) {
    return ctap::Status::NOT_ALLOWED;
  }

  pinUvAuthToken_.clear();
  pinUvVerified_ = false;
  keyAgreementPriv_.clear();
  keyAgreementPub_.clear();
  nonResidentCounters_.clear();
  pendingAssertions_.clear();
  pendingIndex_ = 0;
  pendingUserSelected_ = false;
  canceled_ = false;
  return ctap::Status::OK;
}

}  // namespace fido2
