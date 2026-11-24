#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ui {

// The three terminal outcomes of a user confirmation prompt.
enum class UiResult { Approved, Rejected, Timeout };

// User interaction never waits longer than this before reporting Timeout.
constexpr uint32_t UI_TIMEOUT_MS = 30000;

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
