#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "../crypto/Crypto.h"
#include "../ctap/Ctap.h"
#include "../storage/CredentialStore.h"
#include "../ui/Ui.h"
#include "../util/Bytes.h"

namespace fido2 {

// CTAP2 command handler. The constructor and getInfo are complete here; the
// remaining methods are stubs to be filled in by Tasks 7-9. Signatures, member
// references and the private state hooks below are the cross-task contract.
class Authenticator {
 public:
  Authenticator(crypto::Crypto& crypto, storage::CredentialStore& store,
                ui::Ui& ui)
      : crypto_(crypto),
        store_(store),
        ui_(ui),
        bootMs_(nowMs()),
        canceled_(false) {}

  virtual ~Authenticator() = default;

  // Millisecond clock hook for PIN/UV token expiry. Firmware uses
  // millis(); native tests override with a controllable counter.
  virtual uint32_t nowMs() const;

  // Move the factory-reset window to when BLE is actually usable.
  void markBootReady();

  // Implemented in ctap/MakeCredential.cpp.
  virtual ctap::Status makeCredential(const ctap::MakeCredentialRequest&,
                                      util::Bytes&);

  // Implemented in ctap/GetAssertion.cpp.
  virtual ctap::Status getAssertion(const ctap::GetAssertionRequest&,
                                    util::Bytes&);

  virtual ctap::Status getNextAssertion(util::Bytes&);

  // Implemented in ctap/ClientPin.cpp.
  virtual ctap::Status clientPin(const ctap::ClientPinRequest&, util::Bytes&);

  virtual ctap::Status getInfo(util::Bytes& response) {
    return ctap::encodeGetInfo(response);
  }

  // Implemented in fido2/Authenticator.cpp. CTAP 2.0 selection only shows a
  // status message; it does not advertise CTAP 2.1 capabilities.
  virtual ctap::Status selection(util::Bytes& response);

  // Implemented in fido2/Authenticator.cpp.
  virtual ctap::Status reset();

  virtual void cancel() {
    canceled_ = true;
    clearPendingAssertions();
    util::secureClear(pinUvAuthToken_);
    pinUvVerified_ = false;
    util::secureClear(keyAgreementPriv_);
    keyAgreementPub_.clear();
    // Non-resident sign counters deliberately survive cancel(): only a device
    // reset/restart may discard them.
  }

 protected:
  // Zeroizes pending private keys and drops the stale assertion sequence.
  void clearPendingAssertions();
  // Zeroizes pending keys from `first` onward before the caller drops them.
  void wipePendingAssertionsFrom(size_t first);
  // One credential in the pending getNextAssertion sequence. Everything the
  // response needs is captured here because getNextAssertion takes no request.
  struct PendingAssertion {
    std::string rpId;
    util::Bytes rpIdHash;
    util::Bytes clientDataHash;
    util::Bytes credentialId;
    util::Bytes privateKey;
    util::Bytes userId;
    std::string userName;
    std::string userDisplayName;
    uint32_t signCount = 0;
    bool discoverable = false;
    bool persisted = false;  // Stored record: signCount goes to the NVS store.
  };

  // Prompts once, encodes one assertion and commits its sign counter only
  // after every fallible step has succeeded. Any failure ends the sequence.
  ctap::Status issuePendingAssertion(size_t index, util::Bytes& response);

  // PIN/UV auth protocol 1, subcommand 0x05: constant-time verification of
  // authenticate(pinUvAuthToken, clientDataHash) with no state mutation.
  bool verifyPinUvAuthParam(util::ByteSpan param, util::ByteSpan clientDataHash);
  // PIN/UV token younger than 60 s (wrap-safe) and still present.
  bool pinUvTokenValid() const;
  // A button prompt can outlast the token; re-check before asserting UV.
  ctap::Status ensureFreshPinUvToken(bool verified);
  // Shared gate used by makeCredential and getAssertion. It ignores the token
  // while no PIN exists, so an unverified UV request stays honest, and sets
  // `verified` only after a valid 16-byte HMAC from an issued token.
  ctap::Status checkPinUvAuth(const util::Bytes& param, uint8_t protocol,
                              util::ByteSpan clientDataHash, bool uvRequested,
                              bool& verified);

  crypto::Crypto& crypto_;
  storage::CredentialStore& store_;
  ui::Ui& ui_;

  // State reserved for the pending getNextAssertion sequence and the PIN/UV
  // auth token produced by clientPIN. cancel() invalidates both.
  std::vector<PendingAssertion> pendingAssertions_;
  size_t pendingIndex_ = 0;
  bool pendingUserSelected_ = false;  // UI actually selected one of the accounts.
  // Original getAssertion option "up". A silent probe (up=false) still signs,
  // but without a prompt and with the UP flag clear. getNextAssertion inherits
  // it because that command carries no options of its own.
  bool pendingRequirePresence_ = true;
  util::Bytes pinUvAuthToken_;
  uint32_t pinUvTokenAtMs_ = 0;  // Last issuance/use of pinUvAuthToken_.
  bool pinUvVerified_ = false;  // Last getAssertion used a verified token.
  // Volatile key-agreement key regenerated by every getKeyAgreement call.
  util::Bytes keyAgreementPriv_;
  util::Bytes keyAgreementPub_;
  // Power-on instant for the CTAP2 factory-reset window (wrap-safe).
  uint32_t bootMs_;
  bool canceled_;
};

}  // namespace fido2
