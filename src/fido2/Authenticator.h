#pragma once

#include <cstdint>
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

  virtual ctap::Status getAssertion(const ctap::GetAssertionRequest&,
                                    util::Bytes&) {
    return ctap::Status::NOT_ALLOWED;
  }

  virtual ctap::Status getNextAssertion(util::Bytes&) {
    return ctap::Status::NOT_ALLOWED;
  }

  virtual ctap::Status clientPin(const ctap::ClientPinRequest&, util::Bytes&) {
    return ctap::Status::NOT_ALLOWED;
  }

  virtual ctap::Status getInfo(util::Bytes& response) {
    return ctap::encodeGetInfo(response);
  }

  virtual ctap::Status reset() { return ctap::Status::NOT_ALLOWED; }

  virtual void cancel() {
    canceled_ = true;
    pendingAssertions_.clear();
    pinUvAuthToken_.clear();
  }

 protected:
  crypto::Crypto& crypto_;
  storage::CredentialStore& store_;
  ui::Ui& ui_;

  // State reserved for the pending getNextAssertion sequence and the PIN/UV
  // auth token produced by clientPIN. cancel() invalidates both.
  std::vector<util::Bytes> pendingAssertions_;
  util::Bytes pinUvAuthToken_;
  bool canceled_;
};

}  // namespace fido2
