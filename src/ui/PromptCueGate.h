#pragma once

namespace ui {

// Allows exactly one prompt sound per CTAP ceremony. The UI calls claim() at
// the first dialog of a command; later dialogs (multiple accounts or
// getNextAssertion) must not repeat the cue. The existing IdleGuard calls
// showIdle() on exit, which resets the gate for the next command.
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
