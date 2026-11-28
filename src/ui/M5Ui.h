#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "Ui.h"

namespace ui {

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

  M5Ui();

  // Call once after M5.begin() and after HOLD has been driven HIGH. Re-call is
  // harmless. If no display is detected, every prompt fails closed with
  // UiResult::Rejected and selectAccount() returns kAccountRejected.
  void begin();

  // True when a display was detected and begin() completed. main() uses this
  // to choose the reject-only fallback when M5/M5Ui initialisation fails.
  bool ready() const { return ready_; }

  UiResult confirmRegistration(const std::string& rpId,
                               const std::string& user) override;
  UiResult confirmAuthentication(const std::string& rpId,
                                 const std::string& user) override;
  int selectAccount(const std::vector<std::string>& names) override;
  void showStatus(const std::string& text) override;
  void showIdle() override;

 private:
  UiResult confirm(const char* title, const std::string& rpId,
                   const std::string& user);
  void drawPrompt(const std::string& title, const std::string& detail,
                  const char* footer);
  void drawStatus(const std::string& text);
  void drawIdle();
  void drawWrapped(const std::string& text);
  void sendUpNeeded() const;
  static void powerOff();

  bool ready_;
  std::string status_;
};

}  // namespace ui
