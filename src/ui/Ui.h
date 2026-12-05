#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ui {

// Terminal outcomes of a user confirmation prompt. Canceled is a host CTAP
// CANCEL, distinct from a local B-hold rejection and from a timeout.
enum class UiResult { Approved, Rejected, Canceled, Timeout };

// User interaction never waits longer than this before reporting Timeout.
constexpr uint32_t UI_TIMEOUT_MS = 30000;

// Roles shared by every blocking screen. A confirms everywhere; on the
// account picker B advances to the next entry and C returns to the previous
// one. C hold is handled separately as the power-off gesture.
enum class AccountButton { None, Confirm, Next, Previous };

// Six-digit PIN as shown for BLE pairing. Leading zeros are significant.
inline std::string formatPairingPasskey(uint32_t passkey) {
  const std::string digits = std::to_string(passkey % 1000000);
  return std::string(6 - digits.size(), '0') + digits;
}

constexpr AccountButton accountButton(int buttonIndex) {
  return buttonIndex == 0
             ? AccountButton::Confirm
             : (buttonIndex == 1
                    ? AccountButton::Next
                    : (buttonIndex == 2 ? AccountButton::Previous
                                        : AccountButton::None));
}

// Hardware-independent presentation layer. The firmware supplies an M5Unified
// backed implementation; native tests use the scriptable fake in Fakes.h.
// The four signatures below are part of the pinned cross-module contract.
class Ui {
 public:
  virtual ~Ui() = default;

  virtual UiResult confirmRegistration(const std::string& rpId,
                                       const std::string& user) = 0;
  virtual UiResult confirmAuthentication(const std::string& rpId,
                                         const std::string& user) = 0;
  virtual int selectAccount(const std::vector<std::string>& names) = 0;
  virtual void showStatus(const std::string& text) = 0;
  // BLE pairing PIN. Default no-ops keep reject-only and non-displaying
  // implementations valid.
  virtual void showPairingPasskey(uint32_t passkey) { (void)passkey; }
  virtual void clearPairingPasskey() {}
  // Return to the neutral idle screen with the waiting hint once a CTAP
  // operation has left its interactive phase. Default no-op keeps
  // non-displaying Ui implementations valid.
  virtual void showIdle() {}
};

// Scope guard used by CTAP operations that may prompt the user. It restores
// the idle screen on every exit path (approval, rejection, timeout or error)
// without flashing idle between an account picker and its follow-up prompt.
class IdleGuard final {
 public:
  explicit IdleGuard(Ui& ui) : ui_(ui) {}
  ~IdleGuard() { ui_.showIdle(); }

  IdleGuard(const IdleGuard&) = delete;
  IdleGuard& operator=(const IdleGuard&) = delete;

 private:
  Ui& ui_;
};

}  // namespace ui
