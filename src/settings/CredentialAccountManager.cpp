#include "CredentialAccountManager.h"

#include "../storage/CredentialStore.h"

namespace settings {

CredentialAccountManager::CredentialAccountManager(
    storage::CredentialStore& store)
    : store_(store) {}

bool CredentialAccountManager::list(std::vector<AccountEntry>& out) {
  return store_.listCredentials(out);
}

bool CredentialAccountManager::erase(uint32_t slot) {
  return store_.eraseCredential(slot);
}

bool CredentialAccountManager::eraseAll() {
  return store_.eraseCredentials();
}

}  // namespace settings
