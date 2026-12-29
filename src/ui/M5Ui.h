#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "../settings/CredentialAccountManager.h"
#include "../settings/Settings.h"
#include "PromptCueGate.h"
#include "StatusFormat.h"
#include "Ui.h"

namespace ui {

inline const char* registrationBadge(const std::string& rpId) {
  if (rpId == "factory reset") {
    return "Factory reset";
  }
  if (rpId == "Set PIN" || rpId == "Change PIN" ||
      rpId == "Get PIN token" || rpId == "Select device") {
    return rpId.c_str();
  }
  return "Register";
}

// M5Unified-backed UI. Arduino/M5Unified types are confined to M5Ui.cpp, so
// this header can also be included by the native contract tests.
//
// Button map (shared by every blocking screen):
//   A short : confirm (including the highlighted account)
//   B short : next account on the selection screen; reject on a prompt
//   B hold  : reject while selecting an account
//   C short : previous account on the selection screen
//   C hold  : power off by pulling HOLD (GPIO 4) LOW; it stays HIGH otherwise
// No screen ever approves automatically: rejection and the 30 s millis()
// timeout are distinct, fail-closed outcomes.
class M5Ui final : public Ui {
 public:
  // selectAccount() return convention. A non-negative value is a zero-based
  // index into the vector passed to selectAccount(); these negative values
  // mean no account was chosen. Callers treat every negative value as "no
  // choice" and must never use it as an index (see GetAssertion.cpp).
  static constexpr int kAccountRejected = -1;
  static constexpr int kAccountTimeout = -2;
  // A host CTAP CANCEL; unlike B-hold, it must not fall through to a prompt.
  static constexpr int kAccountCanceled = -3;

  M5Ui();

  // Call once after M5.begin() and after HOLD has been driven HIGH. Re-call is
  // harmless. If no display is detected, every prompt fails closed with
  // UiResult::Rejected and selectAccount() returns kAccountRejected.
  // Settings are inert until the dependencies are attached here; the orientation
  // is loaded from storage and applied before the first draw.
  void begin(settings::SettingsStore& settings,
             settings::CredentialAccountManager& accounts);

  // Called once per Arduino loop() while BLE is running. A long A press is
  // accepted only on the idle screen; the settings loop is blocking and
  // returns only after the menu closes or a CTAP prompt takes over.
  void poll();

  // True when a display was detected and begin() completed. main() uses this
  // to choose the reject-only fallback when M5/M5Ui initialisation fails.
  bool ready() const { return ready_; }

  UiResult confirmRegistration(const std::string& rpId,
                               const std::string& user) override;
  UiResult confirmAuthentication(const std::string& rpId,
                                 const std::string& user) override;
  int selectAccount(const std::vector<std::string>& names) override;
  void showStatus(const std::string& text) override;
  void showPairingPasskey(uint32_t passkey) override;
  void clearPairingPasskey() override;
  void showIdle() override;

 private:
  enum class Screen : uint8_t { Idle, Prompt, Status, Menu, Pairing };

  UiResult confirm(const char* title, const std::string& rpId,
                   const std::string& user);
  void drawChrome();
  void drawStatusBar();
  void drawFooter(const char* footer);
  void drawCard(const char* badge, const std::vector<std::string>& lines,
                const char* footer);
  void drawMenu(const settings::MenuView& view);
  void runSettings();
  void drawScreen();
  void syncChrome();
  void redraw();
  void refreshChrome();
  // M5GFX resets the cursor to x=0 on every newline, so wrapping must restore
  // an explicit x before each printed line to stay inside the card frame.
  void drawWrapped(const std::string& text, int x);
  void sendUpNeeded() const;
  void playStartupCue();
  void playPromptCue();
  void resetPromptCue();
  static void powerOff();

  Screen screen_ = Screen::Idle;
  std::string badge_;
  std::vector<std::string> lines_;
  std::string footer_;
  BatteryLevelFilter batteryFilter_;
  bool bleConnected_ = false;
  uint32_t lastChrome_ = 0;
  bool ready_;
  bool settingsHoldBlocked_ = false;
  bool settingsLoopActive_ = false;
  settings::SettingsStore* settings_ = nullptr;
  settings::SettingsMenu menu_;
  settings::Orientation appliedOrientation_ = settings::kDefaultOrientation;
  ui::PromptCueGate promptCueGate_;
};

}  // namespace ui
