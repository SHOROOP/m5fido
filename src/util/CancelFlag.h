#pragma once

#include <atomic>

namespace util {

// One-way signal shared between the BLE callbacks (which receive CTAP CANCEL
// and disconnects) and the blocking UI prompt loop. No key material or PIN
// state is stored here.
class CancelFlag {
 public:
  void request() { pending_.store(true, std::memory_order_release); }
  void clear() { pending_.store(false, std::memory_order_relaxed); }
  bool pending() const { return pending_.load(std::memory_order_acquire); }

  // Atomically reports and clears a pending request. The caller performs the
  // authenticator-side cleanup once it observes the request.
  bool consume() { return pending_.exchange(false, std::memory_order_acq_rel); }

 private:
  std::atomic<bool> pending_{false};
};

}  // namespace util
