#pragma once

#include "Settings.h"

namespace storage {
class CredentialStore;
}

namespace settings {

// Adapts storage::CredentialStore to the UI-facing AccountManager interface.
// Deletion only removes credential records; PIN state and the device secret
// are never touched here (CTAP reset remains the only factory reset).
class CredentialAccountManager final : public AccountManager {
 public:
  explicit CredentialAccountManager(storage::CredentialStore& store);

  bool list(std::vector<AccountEntry>& out) override;
  bool erase(uint32_t slot) override;
  bool eraseAll() override;

 private:
  storage::CredentialStore& store_;
};

}  // namespace settings
