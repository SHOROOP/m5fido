#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <queue>
#include <utility>

#include "../util/Bytes.h"
#include "FidoFraming.h"

namespace fido2 {
class Authenticator;
}  // namespace fido2

namespace ui {
class Ui;
}  // namespace ui

namespace fido_ble {

// ESP_GATT_PERM_READ_ENC_MITM | ESP_GATT_PERM_WRITE_ENC_MITM from the
// espressif32 2.0.x SDK. Plain bits keep the native test Arduino-free. MITM is
// required, not just encryption: a Just Works bond must not reach CTAP.
constexpr uint32_t kFidoGattPermissions = (1u << 2) | (1u << 6);

// ESP_BLE_SEC_ENCRYPT and ESP_LE_AUTH_REQ_SC_MITM_BOND from core 2.0.x.
// Display-only passkey entry: the BLE stack generates a 6-digit PIN, the device
// shows it, and the host asks the user to type it, so pairing cannot complete
// without MITM protection.
constexpr uint32_t kFidoPairingEncryptionLevel = 1;
constexpr uint8_t kFidoPairingAuthMode = 0x0D;
// ESP_IO_CAP_OUT (DisplayOnly) and ESP_LE_AUTH_REQ_MITM as plain bits, so the
// native tests stay Arduino-free.
constexpr uint8_t kFidoPairingIoCapability = 0;
constexpr uint8_t kFidoAuthMitmBit = 0x04;
// ESP_LE_AUTH_REQ_SC bit: a legacy passkey pairing also sets MITM but must not
// count as the requested Secure Connections bond.
constexpr uint8_t kFidoAuthScBit = 0x08;

// A bond is only usable when pairing succeeded and negotiated both MITM and
// Secure Connections.
inline bool pairingBondUsable(bool success, uint8_t authMode) {
  return success && (authMode & kFidoAuthMitmBit) != 0 &&
         (authMode & kFidoAuthScBit) != 0;
}

// Only a stored bond is cached: pairing may finish on an open connection.
template <typename Lookup>
bool cachedBond(bool& cached, Lookup lookup) {
  if (!cached) {
    cached = lookup();
  }
  return cached;
}

constexpr size_t kDefaultFragmentSize = 20;  // ATT_MTU 23 minus 3 bytes.
constexpr uint16_t kDefaultAttMtu = 23;
constexpr uint16_t kRequestedMtu = 517;  // 514-byte ATT payload, > 512.
constexpr size_t kMaxQueuedRequests = 4;
inline bool queueIsFull(size_t queued) { return queued >= kMaxQueuedRequests; }

template <typename Request>
inline void clearRequestPayload(Request& request) {
  util::secureClear(request.payload);
}

template <typename Queue>
inline void clearRequestPayloads(Queue& queue) {
  while (!queue.empty()) {
    clearRequestPayload(queue.front());
    queue.pop();
  }
}

// Returns false on disconnect and leaves unhandled requests in the queue.
template <typename Request, typename Handle>
bool drainRequests(std::queue<Request>& pending, std::atomic<bool>& disconnect,
                   Handle handle) {
  while (!pending.empty()) {
    if (disconnect.exchange(false)) {
      return false;
    }
    Request request = std::move(pending.front());
    pending.pop();
    handle(request);
  }
  return true;
}

inline size_t fragmentSizeForMtu(uint16_t mtu) {
  const size_t payload =
      mtu > 3 ? static_cast<size_t>(mtu - 3) : kDefaultFragmentSize;
  return std::max(kDefaultFragmentSize,
                  std::min(payload, CONTROL_POINT_LENGTH));
}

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

  // Starts the BLE controller without creating GATT services or advertising.
  // Call before reseeding crypto; begin() starts GATT after storage is ready.
  void initRadio();

  // Creates the GATT service/characteristics, configures pairing and MTU and
  // starts advertising. Call once from setup() after Serial.begin().
  // clearLegacyBonds removes every stored bond first (one-time upgrade from
  // just-works pairing); if removal fails, BLE stays off and false is returned.
  bool begin(bool clearLegacyBonds = false);

  // Drains queued requests. Call on every Arduino loop() iteration.
  void loop();

  // Binds the UI used to report pairing failures on the main task.
  void setUi(ui::Ui& ui);

  // Sends one already-framed BLE fragment (initiating or continuation), at most
  // CONTROL_POINT_LENGTH bytes. Responses are split with splitFrame() and each
  // fragment is passed here separately.
  void notifyFrame(util::ByteSpan frame);

  // Sends a framed CTAP BLE KEEPALIVE while a CTAP request is being processed.
  // M5Ui calls this from its blocking confirmation loop; calls outside request
  // processing are ignored.
  void sendKeepalive(uint8_t status);

  // Status bar only: no host connection exists until begin() creates the
  // GATT server.
  bool connected() const;

  // True once a CTAP CANCEL frame or a host disconnect has arrived. Consumes
  // the request and clears pending CTAP/PIN state; a blocking UI prompt calls
  // this on every poll so it can close without waiting for loop().
  bool consumeCancelRequest();

 private:
  Impl* impl_;

  // Splits a status payload into on-air fragments and notifies each one.
  void sendResponse(uint8_t cmd, const util::Bytes& payload);

  // Removes every stored bond. Any read/remove error returns false so the
  // caller can retry the migration on the next boot.
  bool removeAllBonds();
};

// Returns the most recently constructed live FidoBle, or nullptr. Used by M5Ui
// to send keepalives from its blocking user-presence prompt.
FidoBle* activeInstance();

}  // namespace fido_ble
