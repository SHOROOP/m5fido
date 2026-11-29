#include "FidoBle.h"

#include <Arduino.h>
#include <BLE2902.h>
#include <BLEDevice.h>
#include <BLESecurity.h>
#include <BLEServer.h>
#include <BLEService.h>

#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <queue>
#include <string>
#include <utility>

#include "../ctap/Ctap.h"
#include "../ctap/Types.h"
#include "../fido2/Authenticator.h"
#include "../ui/Ui.h"
#include "../util/CancelFlag.h"
#include "FidoFraming.h"

namespace fido_ble {

namespace {

constexpr char kDeviceName[] = "M5Stick FIDO2";
constexpr char kControlPointUuid[] =
    "F1D0FFF1-DEAA-ECEE-B42F-C9BA7ED623BB";
constexpr char kStatusUuid[] = "F1D0FFF2-DEAA-ECEE-B42F-C9BA7ED623BB";
constexpr char kLengthUuid[] = "F1D0FFF3-DEAA-ECEE-B42F-C9BA7ED623BB";
constexpr char kRevisionUuid[] = "F1D0FFF4-DEAA-ECEE-B42F-C9BA7ED623BB";

constexpr size_t kMaxQueuedRequests = 4;
constexpr size_t kDefaultFragmentSize = 20;  // ATT_MTU 23 minus 3 bytes.
constexpr uint16_t kRequestedMtu = 517;      // 514-byte ATT payload, > 512.

struct Request {
  uint8_t cmd;
  util::Bytes payload;
  bool cancel = false;
};

FidoBle* g_activeInstance = nullptr;

class ServerCallbacks;
class ControlPointCallbacks;
class SecurityCallbacks;

}  // namespace

// Everything that touches Arduino/BLE lives in this private implementation.
struct FidoBle::Impl {
  explicit Impl(fido2::Authenticator& auth);

  fido2::Authenticator& auth;
  BLEServer* server;
  BLECharacteristic* controlPoint;
  BLECharacteristic* status;
  ServerCallbacks* serverCallbacks;
  ControlPointCallbacks* controlPointCallbacks;
  SecurityCallbacks* securityCallbacks;
  ui::Ui* ui;
  std::atomic<bool> pairingFailed;
  // Idle disconnects have no queued CANCEL to dispatch; loop() consumes this
  // flag on the main task and cancels CTAP state there.
  std::atomic<bool> disconnectCancel;

  // Guards the assembler, the request queue and the keepalive state. BLE
  // callbacks only touch these fields; CTAP work happens in loop().
  std::mutex stateMutex;
  FrameAssembler assembler;
  std::queue<Request> requests;
  bool restartAdvertising;
  bool keepaliveActive;
  bool queueDropped;
  // Set directly by BLE callbacks so a blocking UI prompt can react without
  // waiting for loop() to drain the request queue.
  util::CancelFlag hostCancel;

  // Notification is serialized separately: notify() may block in the GATT
  // stack, and it must never hold the callback-side state mutex.
  std::mutex sendMutex;

  void onControlPointWrite(const uint8_t* data, size_t size) {
    if (data == nullptr || size == 0 || size > CONTROL_POINT_LENGTH) {
      std::lock_guard<std::mutex> lock(stateMutex);
      assembler.reset();
      return;
    }

    const util::ByteSpan frame(data, size);
    std::lock_guard<std::mutex> lock(stateMutex);
    // An initiating fragment has its command byte's high bit set; everything
    // else (including a stray continuation) must be rejected and discarded.
    const bool accepted = (data[0] & 0x80) != 0 ? assembler.init(frame)
                                                : assembler.append(frame);
    if (!accepted) {
      assembler.reset();
      return;
    }
    if (!assembler.complete()) {
      return;
    }

    Request request;
    request.cmd = assembler.cmd();
    request.payload = assembler.payload();
    assembler.reset();

    // A new CTAP request supersedes a cancel from a previous host interaction,
    // including a disconnect while idle: the flag is cleared before any new
    // prompt starts. A cancel that arrives after this write sets it again.
    if (request.cmd == CMD_CANCEL) {
      hostCancel.request();
      request.cancel = true;
    } else if (request.cmd == CMD_MSG) {
      if (ctap::isCancelRequest(util::ByteSpan(request.payload.data(),
                                               request.payload.size()))) {
        hostCancel.request();
        request.cancel = true;
      } else {
        hostCancel.clear();
      }
    }

    if (requests.size() >= kMaxQueuedRequests) {
      // Log from loop(), never from the BLE callback.
      queueDropped = true;
      return;
    }
    requests.push(std::move(request));
  }

  void onDisconnect() {
    std::lock_guard<std::mutex> lock(stateMutex);
    assembler.reset();
    while (!requests.empty()) {
      requests.pop();
    }
    keepaliveActive = false;
    restartAdvertising = true;
    hostCancel.request();
    disconnectCancel.store(true);
  }

  // Fragment size must fit the peer's negotiated ATT_MTU; otherwise the ESP32
  // GATT stack would emit an over-long notification.
  size_t fragmentSize() const {
    size_t size = kDefaultFragmentSize;
    const std::map<uint16_t, conn_status_t> peers = server->getPeerDevices(false);
    for (std::map<uint16_t, conn_status_t>::const_iterator it = peers.begin();
         it != peers.end(); ++it) {
      size = it->second.mtu > 3 ? it->second.mtu - 3 : kDefaultFragmentSize;
      break;
    }
    size = std::min(size, CONTROL_POINT_LENGTH);
    return std::max(size, kDefaultFragmentSize);
  }
};

namespace {

class ServerCallbacks : public BLEServerCallbacks {
 public:
  explicit ServerCallbacks(FidoBle::Impl& impl) : impl_(impl) {}

  void onDisconnect(BLEServer*) override { impl_.onDisconnect(); }

 private:
  FidoBle::Impl& impl_;
};

class ControlPointCallbacks : public BLECharacteristicCallbacks {
 public:
  explicit ControlPointCallbacks(FidoBle::Impl& impl) : impl_(impl) {}

  void onWrite(BLECharacteristic*, esp_ble_gatts_cb_param_t* param) override {
    if (param == nullptr) {
      return;
    }
    impl_.onControlPointWrite(param->write.value, param->write.len);
  }

 private:
  FidoBle::Impl& impl_;
};

// BLE pairing is requested at MITM encryption level. Until Task 11 adds a
// passkey screen the device has no usable display/input for numeric comparison,
// so the IO capability is "no input/no output" (Just Works). No passkey, PIN or
// key material is logged here.
class SecurityCallbacks : public BLESecurityCallbacks {
 public:
  explicit SecurityCallbacks(FidoBle::Impl& impl) : impl_(impl) {}

  uint32_t onPassKeyRequest() override { return 0; }
  void onPassKeyNotify(uint32_t) override {}
  bool onSecurityRequest() override { return true; }
  void onAuthenticationComplete(esp_ble_auth_cmpl_t cmpl) override {
    if (!cmpl.success) {
      impl_.pairingFailed = true;
    }
  }
  bool onConfirmPIN(uint32_t) override { return true; }

 private:
  FidoBle::Impl& impl_;
};

}  // namespace

FidoBle::Impl::Impl(fido2::Authenticator& auth)
    : auth(auth),
      server(nullptr),
      controlPoint(nullptr),
      status(nullptr),
      serverCallbacks(new ServerCallbacks(*this)),
      controlPointCallbacks(new ControlPointCallbacks(*this)),
      securityCallbacks(new SecurityCallbacks(*this)),
      ui(nullptr),
      pairingFailed(false),
      disconnectCancel(false),
      restartAdvertising(false),
      keepaliveActive(false),
      queueDropped(false) {}

FidoBle::FidoBle(fido2::Authenticator& authenticator)
    : impl_(new Impl(authenticator)) {
  g_activeInstance = this;
}

FidoBle::~FidoBle() {
  if (g_activeInstance == this) {
    g_activeInstance = nullptr;
  }
  delete impl_;
}

bool FidoBle::connected() const {
  return impl_->server != nullptr && impl_->server->getConnectedCount() > 0;
}

void FidoBle::setUi(ui::Ui& ui) { impl_->ui = &ui; }

bool FidoBle::consumeCancelRequest() {
  // M5Ui calls this synchronously from its blocking prompt, which is inside
  // ctap::dispatch() on this same loop() task. BLE callbacks only set the
  // atomic flag, so auth.cancel() cannot race with an active dispatch here.
  if (!impl_->hostCancel.consume()) {
    return false;
  }
  // The host is gone or asked to cancel; drop pending assertions and PIN/UV
  // state now instead of waiting for the queued CTAP command to be dispatched.
  impl_->auth.cancel();
  return true;
}

void FidoBle::begin() {
  BLEDevice::init(kDeviceName);
  BLEDevice::setEncryptionLevel(ESP_BLE_SEC_ENCRYPT_MITM);
  BLEDevice::setSecurityCallbacks(impl_->securityCallbacks);

  BLESecurity pairing;
  pairing.setCapability(ESP_IO_CAP_NONE);
  pairing.setAuthenticationMode(ESP_LE_AUTH_REQ_SC_MITM_BOND);
  pairing.setInitEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
  pairing.setRespEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
  pairing.setKeySize(16);

  // BLEDevice::setMTU exists in espressif32@6.7.0 ( BleDevice.h ); it sets the
  // local ATT MTU used during negotiation. 517 leaves 514 payload bytes, so a
  // 512-byte FIDO fragment fits. If a client never requests a larger MTU,
  // fragmentSize() falls back to 20-byte notifications.
  if (BLEDevice::setMTU(kRequestedMtu) != ESP_OK) {
    Serial.println("BLE: local MTU 517 rejected, using smaller fragments");
  }

  impl_->server = BLEDevice::createServer();
  impl_->server->setCallbacks(impl_->serverCallbacks);

  BLEService* service =
      impl_->server->createService(BLEUUID(static_cast<uint16_t>(0xFFFD)));

  impl_->controlPoint = service->createCharacteristic(
      BLEUUID(kControlPointUuid),
      BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR);
  impl_->controlPoint->setCallbacks(impl_->controlPointCallbacks);

  impl_->status = service->createCharacteristic(BLEUUID(kStatusUuid),
                                                BLECharacteristic::PROPERTY_NOTIFY);
  impl_->status->addDescriptor(new BLE2902());

  // FIDO BLE Control Point Length: big-endian 512.
  uint8_t lengthValue[2] = {0x02, 0x00};
  BLECharacteristic* length = service->createCharacteristic(
      BLEUUID(kLengthUuid), BLECharacteristic::PROPERTY_READ);
  length->setValue(lengthValue, sizeof(lengthValue));

  // Service Revision Bitfield: bit 0x20 = FIDO 2.0 revision 1.
  uint8_t revisionValue[1] = {0x20};
  BLECharacteristic* revision = service->createCharacteristic(
      BLEUUID(kRevisionUuid), BLECharacteristic::PROPERTY_READ);
  revision->setValue(revisionValue, sizeof(revisionValue));

  service->start();

  BLEAdvertising* advertising = impl_->server->getAdvertising();
  advertising->addServiceUUID(BLEUUID(static_cast<uint16_t>(0xFFFD)));
  advertising->setAppearance(0x0000);
  advertising->start();
}

void FidoBle::loop() {
  bool restart = false;
  bool dropped = false;
  std::queue<Request> pending;
  {
    std::lock_guard<std::mutex> lock(impl_->stateMutex);
    restart = impl_->restartAdvertising;
    impl_->restartAdvertising = false;
    dropped = impl_->queueDropped;
    impl_->queueDropped = false;
    std::swap(pending, impl_->requests);
  }
  // A disconnect with no active prompt leaves no queued CANCEL; clear pending
  // CTAP state here instead of from the BLE callback.
  if (impl_->disconnectCancel.exchange(false)) {
    impl_->auth.cancel();
  }
  if (restart) {
    BLEDevice::startAdvertising();
  }
  if (dropped) {
    Serial.println("BLE: request queue full, dropping frame");
  }
  while (!pending.empty()) {
    const Request request = std::move(pending.front());
    pending.pop();

    if (request.cmd == CMD_CANCEL || request.cancel) {
      // No reply on the status characteristic: a cancel closes the pending
      // prompt via the atomic flag and must not produce a second success.
      impl_->auth.cancel();
      continue;
    }
    if (request.cmd == CMD_PING) {
      sendResponse(CMD_PING, request.payload);
      continue;
    }
    if (request.cmd != CMD_MSG) {
      // KEEPALIVE from the client and unknown commands are outgoing-only or
      // unsupported; neither produces a response.
      continue;
    }

    {
      std::lock_guard<std::mutex> lock(impl_->stateMutex);
      impl_->keepaliveActive = true;
    }
    // PROCESSING goes first so the host sees an in-progress operation before
    // the UI's up-needed KEEPALIVEs; both extend its waiting window.
    sendKeepalive(fido_ble::kKeepaliveProcessing);

    util::Bytes response;
    const ctap::Status status = ctap::dispatch(
        util::ByteSpan(request.payload.data(), request.payload.size()),
        response, impl_->auth);

    {
      std::lock_guard<std::mutex> lock(impl_->stateMutex);
      impl_->keepaliveActive = false;
    }

    if (status == ctap::Status::OK) {
      response.insert(response.begin(),
                      ctap::statusCode(ctap::Status::OK));  // status || CBOR
      sendResponse(CMD_MSG, response);
    } else {
      const util::Bytes error = {ctap::statusCode(status)};
      sendResponse(CMD_ERROR, error);
    }
  }
  // Draw last: CTAP handlers use IdleGuard and would otherwise repaint over
  // the pairing warning in the same loop iteration.
  if (impl_->pairingFailed.exchange(false) && impl_->ui != nullptr) {
    impl_->ui->showStatus("Pairing failed - re-pair");
  }
}

void FidoBle::sendResponse(uint8_t cmd, const util::Bytes& payload) {
  const size_t fragmentSize = impl_->fragmentSize();
  const util::Bytes framed =
      splitFrame(cmd, util::ByteSpan(payload.data(), payload.size()),
                 fragmentSize);
  size_t offset = 0;
  while (offset < framed.size()) {
    const size_t length = std::min(fragmentSize, framed.size() - offset);
    notifyFrame(util::ByteSpan(framed.data() + offset, length));
    offset += length;
  }
}

void FidoBle::notifyFrame(util::ByteSpan frame) {
  if (frame.data == nullptr || frame.size == 0 ||
      frame.size > CONTROL_POINT_LENGTH || impl_->status == nullptr) {
    return;
  }
  const std::string value(reinterpret_cast<const char*>(frame.data),
                          frame.size);
  std::lock_guard<std::mutex> lock(impl_->sendMutex);
  impl_->status->setValue(value);
  impl_->status->notify();
}

void FidoBle::sendKeepalive(uint8_t status) {
  {
    std::lock_guard<std::mutex> lock(impl_->stateMutex);
    if (!impl_->keepaliveActive) {
      return;
    }
  }
  // KEEPALIVE is a CTAP BLE command: it needs the normal initiating-frame
  // header. Sending raw `0x82 || status` made Windows reject the first packet
  // as invalid data before the user could confirm anything.
  const size_t fragmentSize = impl_->fragmentSize();
  const util::Bytes frames = frameKeepalive(status, fragmentSize);
  size_t offset = 0;
  while (offset < frames.size()) {
    const size_t length = std::min(fragmentSize, frames.size() - offset);
    notifyFrame(util::ByteSpan(frames.data() + offset, length));
    offset += length;
  }
}

FidoBle* activeInstance() { return g_activeInstance; }

}  // namespace fido_ble
