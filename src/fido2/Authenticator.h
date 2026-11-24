#pragma once

#include <cstdint>
#include <map>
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
      : crypto_(crypto), store_(store), ui_(ui), canceled_(false) {}

  virtual ~Authenticator() = default;

  // Implemented in ctap/MakeCredential.cpp.
  virtual ctap::Status makeCredential(const ctap::MakeCredentialRequest&,
                                      util::Bytes&);

  // Implemented in ctap/GetAssertion.cpp.
  virtual ctap::Status getAssertion(const ctap::GetAssertionRequest&,
                                    util::Bytes&);

  virtual ctap::Status getNextAssertion(util::Bytes&);

  virtual ctap::Status clientPin(const ctap::ClientPinRequest&, util::Bytes&) {
    return ctap::Status::NOT_ALLOWED;
  }

  virtual ctap::Status getInfo(util::Bytes& response) {
    return ctap::encodeGetInfo(response);
  }

  virtual ctap::Status reset() {
    // Stub: a denied reset must not mutate state. Task 9's real reset() must
    // clear nonResidentCounters_ only after a successful factory reset.
    return ctap::Status::NOT_ALLOWED;
  }

  virtual void cancel() {
    canceled_ = true;
    pendingAssertions_.clear();
    pendingIndex_ = 0;
    pendingUserSelected_ = false;
    pinUvAuthToken_.clear();
    // Non-resident sign counters deliberately survive cancel(): only a device
    // reset/restart may discard them.
  }

 protected:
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

  crypto::Crypto& crypto_;
  storage::CredentialStore& store_;
  ui::Ui& ui_;

  // State reserved for the pending getNextAssertion sequence and the PIN/UV
  // auth token produced by clientPIN. cancel() invalidates both.
  std::vector<PendingAssertion> pendingAssertions_;
  size_t pendingIndex_ = 0;
  bool pendingUserSelected_ = false;  // UI actually selected one of the accounts.
  util::Bytes pinUvAuthToken_;
  bool canceled_;

  // Non-discoverable credentials have no NVS record, so their counters are
  // volatile: keyed by credential ID, incremented per issued assertion. They
  // survive cancel() and are cleared only by Task 9's successful factory
  // reset (or a device restart) — never by the reset() stub.
  std::map<std::string, uint32_t> nonResidentCounters_;
};

}  // namespace fido2
