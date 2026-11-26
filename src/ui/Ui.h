#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ui {

// The three terminal outcomes of a user confirmation prompt.
enum class UiResult { Approved, Rejected, Timeout };

// User interaction never waits longer than this before reporting Timeout.
constexpr uint32_t UI_TIMEOUT_MS = 30000;

// Roles shared by every blocking screen. A confirms everywhere; on the
// account picker B advances to the next entry and C returns to the previous
// one. C hold is handled separately as the power-off gesture.
enum class AccountButton { None, Confirm, Next, Previous };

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
};

}  // namespace ui
