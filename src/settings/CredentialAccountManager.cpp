#include "CredentialAccountManager.h"

#include "../storage/CredentialStore.h"

namespace settings {

CredentialAccountManager::CredentialAccountManager(
    storage::CredentialStore& store)
    : store_(store) {}

bool CredentialAccountManager::list(std::vector<AccountEntry>& out) {
  out.clear();
  std::vector<storage::CredentialSummary> summaries;
  if (!store_.listCredentials(summaries)) {
    return false;
  }
  for (const storage::CredentialSummary& summary : summaries) {
    out.push_back(AccountEntry{summary.slot, summary.rpId, summary.userName,
                               summary.displayName});
  }
  return true;
}

bool CredentialAccountManager::erase(uint32_t slot) {
  return store_.eraseCredential(slot);
}

bool CredentialAccountManager::eraseAll() {
  return store_.eraseCredentials();
}

}  // namespace settings
