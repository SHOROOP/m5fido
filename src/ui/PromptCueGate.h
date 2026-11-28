#pragma once

namespace ui {

// Allows exactly one prompt sound per CTAP command ("ceremony"). Within one
// command, selectAccount() claims the cue and confirmAuthentication() must not
// repeat it. A separate command — including getNextAssertion, which has its own
// IdleGuard — is a new ceremony and may sound again. IdleGuard calls showIdle()
// on exit, which resets the gate for that next command.
class PromptCueGate {
 public:
  bool claim() {
    if (played_) {
      return false;
    }
    played_ = true;
    return true;
  }

  void reset() { played_ = false; }

 private:
  bool played_ = false;
};

}  // namespace ui
