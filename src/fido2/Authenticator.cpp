#include "Authenticator.h"

#include <cstddef>
#include <cstdint>

#ifdef ARDUINO
#include <Arduino.h>
#endif

namespace fido2 {
namespace {

constexpr uint32_t kPinUvTokenLifetimeMs = 10000;
constexpr uint32_t kResetWindowMs = 10000;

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

uint32_t Authenticator::nowMs() const {
#ifdef ARDUINO
  return millis();
#else
  return 0;
#endif
}

bool Authenticator::pinUvTokenValid() const {
  return !pinUvAuthToken_.empty() &&
         static_cast<uint32_t>(nowMs() - pinUvTokenAtMs_) <
             kPinUvTokenLifetimeMs;
}

ctap::Status Authenticator::ensureFreshPinUvToken(bool verified) {
  if (verified && !pinUvTokenValid()) {
    util::secureClear(pinUvAuthToken_);
    pinUvVerified_ = false;
    return ctap::Status::PIN_AUTH_INVALID;
  }
  return ctap::Status::OK;
}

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
  if (!pinUvAuthToken_.empty() && !pinUvTokenValid()) {
    util::secureClear(pinUvAuthToken_);
    return ctap::Status::PIN_AUTH_INVALID;
  }
  if (!verifyPinUvAuthParam(authSpanOf(param), clientDataHash)) {
    return ctap::Status::PIN_AUTH_INVALID;
  }
  pinUvTokenAtMs_ = nowMs();
  verified = true;
  return ctap::Status::OK;
}

ctap::Status Authenticator::selection(util::Bytes& response) {
  ui::IdleGuard restoreIdle(ui_);
  const ui::UiResult confirmation =
      ui_.confirmRegistration("Select device", "confirm with A");
  if (confirmation == ui::UiResult::Timeout) {
    return ctap::Status::USER_ACTION_TIMEOUT;
  }
  if (confirmation != ui::UiResult::Approved) {
    return ctap::Status::OPERATION_DENIED;
  }
  response.clear();
  return ctap::Status::OK;
}

ctap::Status Authenticator::reset() {
  // CTAP2 only allows factory reset shortly after power-on. Check before the
  // prompt so a late request cannot even show the destructive confirmation.
  if (static_cast<uint32_t>(nowMs() - bootMs_) > kResetWindowMs) {
    return ctap::Status::NOT_ALLOWED;
  }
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

  util::secureClear(pinUvAuthToken_);
  pinUvVerified_ = false;
  util::secureClear(keyAgreementPriv_);
  keyAgreementPub_.clear();
  clearPendingAssertions();
  canceled_ = false;
  return ctap::Status::OK;
}

void Authenticator::wipePendingAssertionsFrom(size_t first) {
  for (size_t i = first; i < pendingAssertions_.size(); ++i) {
    util::secureClear(pendingAssertions_[i].privateKey);
  }
}

void Authenticator::clearPendingAssertions() {
  wipePendingAssertionsFrom(0);
  pendingAssertions_.clear();
  pendingIndex_ = 0;
  pendingUserSelected_ = false;
}

}  // namespace fido2
