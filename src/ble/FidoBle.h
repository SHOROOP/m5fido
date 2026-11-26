#pragma once

#include <cstdint>

#include "../util/Bytes.h"

namespace fido2 {
class Authenticator;
}  // namespace fido2

namespace fido_ble {

// FIDO2 CTAP2-over-BLE GATT transport. All BLE/Arduino types live behind the
// opaque Impl in FidoBle.cpp so this header (and main.cpp) stay Arduino-light.
//
// Requests are received in the BLE task, copied into a small queue and handled
// in loop() on the Arduino task; CTAP work never runs in a BLE callback.
class FidoBle {
 public:
  // Opaque BLE-side state; public only so the file-local callback classes in
  // FidoBle.cpp can hold a reference to it.
  struct Impl;

  explicit FidoBle(fido2::Authenticator& authenticator);
  ~FidoBle();

  FidoBle(const FidoBle&) = delete;
  FidoBle& operator=(const FidoBle&) = delete;

  // Creates the GATT service/characteristics, configures pairing and MTU and
  // starts advertising. Call once from setup() after Serial.begin().
  void begin();

  // Drains queued requests. Call on every Arduino loop() iteration.
  void loop();

  // Sends one already-framed BLE fragment (initiating or continuation), at most
  // CONTROL_POINT_LENGTH bytes. Responses are split with splitFrame() and each
  // fragment is passed here separately.
  void notifyFrame(util::ByteSpan frame);

  // Kept for API compatibility with M5Ui. Intentionally a no-op: Windows
  // rejects a 2-byte `0x82 || status` frame received before the response's
  // initiating frame, so emitting one prevents any user confirmation.
  void sendKeepalive(uint8_t status);

 private:
  Impl* impl_;

  // Splits a status payload into on-air fragments and notifies each one.
  void sendResponse(uint8_t cmd, const util::Bytes& payload);
};

// Returns the most recently constructed live FidoBle, or nullptr. Intended for
// Task 11's M5Ui calls activeInstance()->sendKeepalive(0x02) from its blocking
// confirmation loop; the call is currently a no-op for Windows compatibility.
FidoBle* activeInstance();

}  // namespace fido_ble
