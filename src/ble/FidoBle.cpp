#include "FidoBle.h"

#include <Arduino.h>
#include <BLE2902.h>
#include <BLEDevice.h>
#include <BLESecurity.h>
#include <BLEServer.h>
#include <BLEService.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <queue>
#include <string>
#include <utility>
#include <vector>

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
  // BLE-task -> main-task handoff for the pairing PIN screen. The passkey is
  // never logged; it lives only between onPassKeyNotify and the UI draw.
  std::atomic<uint32_t> passkey;
  std::atomic<bool> showPasskey;
  std::atomic<bool> hidePasskey;
  // Idle disconnects have no queued CANCEL to dispatch; loop() consumes this
  // flag on the main task and cancels CTAP state there.
  std::atomic<bool> disconnectCancel;
  // Set by onConnect() and checked by onControlPointWrite() on the BLE task;
  // no CTAP request is accepted from a peer without a stored bond.
  esp_bd_addr_t connectedPeer;
  bool peerConnected;
  bool peerBonded;
  uint16_t cachedMtu_ = kDefaultAttMtu;

  // Guards the assembler, the request queue and the keepalive state. BLE
  // callbacks only touch these fields; CTAP work happens in loop().
  std::mutex stateMutex;
  FrameAssembler assembler;
  std::queue<Request> requests;
  std::queue<uint8_t> droppedCommands;
  bool restartAdvertising;
  bool keepaliveActive;
  uint32_t droppedRequests;
  // Set directly by BLE callbacks so a blocking UI prompt can react without
  // waiting for loop() to drain the request queue.
  util::CancelFlag hostCancel;

  // Notification is serialized separately: notify() may block in the GATT
  // stack, and it must never hold the callback-side state mutex.
  std::mutex sendMutex;

  void onConnect(esp_ble_gatts_cb_param_t* param) {
    if (param == nullptr) {
      return;
    }
    std::lock_guard<std::mutex> lock(stateMutex);
    std::memcpy(connectedPeer, param->connect.remote_bda,
                sizeof(connectedPeer));
    peerConnected = true;
    peerBonded = false;
    cachedMtu_ = kDefaultAttMtu;
  }

  void onMtuChanged(esp_ble_gatts_cb_param_t* param) {
    if (param == nullptr) {
      return;
    }
    std::lock_guard<std::mutex> lock(stateMutex);
    cachedMtu_ = param->mtu.mtu;
  }

  bool peerIsBonded() {
    std::lock_guard<std::mutex> lock(stateMutex);
    if (!peerConnected) {
      return false;
    }
    return cachedBond(peerBonded, [this] {
      int count = esp_ble_get_bond_device_num();
      if (count <= 0) {
        return false;
      }
      std::vector<esp_ble_bond_dev_t> devices(static_cast<size_t>(count));
      if (esp_ble_get_bond_device_list(&count, devices.data()) != ESP_OK) {
        return false;
      }
      for (int i = 0; i < count; ++i) {
        if (std::memcmp(devices[i].bd_addr, connectedPeer,
                        sizeof(connectedPeer)) == 0) {
          return true;
        }
      }
      return false;
    });
  }

  void onControlPointWrite(const uint8_t* data, size_t size) {
    if (!peerIsBonded()) {
      std::lock_guard<std::mutex> lock(stateMutex);
      assembler.reset();
      return;
    }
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

    if (queueIsFull(requests.size())) {
      // Reply from loop(), never from the BLE callback. A dropped request
      // without a response leaves the host waiting until its transport times
      // out.
      util::secureClear(request.payload);
      droppedCommands.push(request.cmd);
      ++droppedRequests;
      return;
    }
    requests.push(std::move(request));
  }

  void onDisconnect() {
    hidePasskey.store(true);
    passkey.store(0);
    std::lock_guard<std::mutex> lock(stateMutex);
    assembler.reset();
    clearRequestPayloads(requests);
    keepaliveActive = false;
    restartAdvertising = true;
    peerConnected = false;
    peerBonded = false;
    cachedMtu_ = kDefaultAttMtu;
    std::memset(connectedPeer, 0, sizeof(connectedPeer));
    hostCancel.request();
    disconnectCancel.store(true);
  }

  // Fragment size must fit the peer's negotiated ATT_MTU; otherwise the ESP32
  // GATT stack would emit an over-long notification.
  size_t fragmentSize() {
    std::lock_guard<std::mutex> lock(stateMutex);
    return fragmentSizeForMtu(cachedMtu_);
  }
};

namespace {

class ServerCallbacks : public BLEServerCallbacks {
 public:
  explicit ServerCallbacks(FidoBle::Impl& impl) : impl_(impl) {}

  void onConnect(BLEServer*, esp_ble_gatts_cb_param_t* param) override {
    impl_.onConnect(param);
  }
  void onMtuChanged(BLEServer*, esp_ble_gatts_cb_param_t* param) override {
    impl_.onMtuChanged(param);
  }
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

// Display-only passkey entry: the stack generates the PIN and shows it here.
// A failed or non-MITM authentication is reported as a pairing failure.
class SecurityCallbacks : public BLESecurityCallbacks {
 public:
  explicit SecurityCallbacks(FidoBle::Impl& impl) : impl_(impl) {}

  // ESP_IO_CAP_OUT never requests a PIN from the device; treat it as an error.
  // The API has no reject return, so the real gate is the MITM-only security
  // requirement and the ENC_MITM characteristic permissions.
  uint32_t onPassKeyRequest() override {
    impl_.pairingFailed = true;
    return 0;
  }
  void onPassKeyNotify(uint32_t passkey) override {
    // A new attempt supersedes a pending hide from the previous completion.
    impl_.hidePasskey = false;
    impl_.passkey = passkey;
    impl_.showPasskey = true;
  }
  bool onSecurityRequest() override { return true; }
  void onAuthenticationComplete(esp_ble_auth_cmpl_t cmpl) override {
    impl_.peerBonded = false;
    // The completion ends this attempt: drop the PIN before the main task can
    // draw a new one, and clear the value itself.
    impl_.showPasskey = false;
    impl_.passkey = 0;
    impl_.hidePasskey = true;
    if (!pairingBondUsable(cmpl.success, cmpl.auth_mode)) {
      impl_.pairingFailed = true;
    }
  }
  // Numeric comparison is not used with ESP_IO_CAP_OUT.
  bool onConfirmPIN(uint32_t) override { return false; }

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
      passkey(0),
      showPasskey(false),
      hidePasskey(false),
      disconnectCancel(false),
      connectedPeer(),
      peerConnected(false),
      peerBonded(false),
      restartAdvertising(false),
      keepaliveActive(false),
      droppedRequests(0) {}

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

void FidoBle::initRadio() { BLEDevice::init(kDeviceName); }

bool FidoBle::begin(bool clearLegacyBonds) {
  BLEDevice::setEncryptionLevel(
      static_cast<esp_ble_sec_act_t>(kFidoPairingEncryptionLevel));
  BLEDevice::setSecurityCallbacks(impl_->securityCallbacks);

  BLESecurity pairing;
  pairing.setCapability(
      static_cast<esp_ble_io_cap_t>(kFidoPairingIoCapability));
  pairing.setAuthenticationMode(
      static_cast<esp_ble_auth_req_t>(kFidoPairingAuthMode));
  pairing.setInitEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
  pairing.setRespEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
  pairing.setKeySize(16);

  // Reject a connection whose negotiated pairing lacks the requested MITM/SC
  // bits instead of letting a Just Works bond reach the GATT layer.
  uint8_t onlySpecifiedAuth = ESP_BLE_ONLY_ACCEPT_SPECIFIED_AUTH_ENABLE;
  esp_ble_gap_set_security_param(ESP_BLE_SM_ONLY_ACCEPT_SPECIFIED_SEC_AUTH,
                                 &onlySpecifiedAuth, sizeof(onlySpecifiedAuth));

  if (clearLegacyBonds && !removeAllBonds()) {
    Serial.println("BLE: legacy bond removal failed; BLE disabled");
    return false;
  }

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
  const esp_gatt_perm_t permissions =
      static_cast<esp_gatt_perm_t>(kFidoGattPermissions);

  impl_->controlPoint = service->createCharacteristic(
      BLEUUID(kControlPointUuid),
      BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR);
  impl_->controlPoint->setCallbacks(impl_->controlPointCallbacks);
  impl_->controlPoint->setAccessPermissions(permissions);

  impl_->status = service->createCharacteristic(BLEUUID(kStatusUuid),
                                                BLECharacteristic::PROPERTY_NOTIFY);
  impl_->status->setAccessPermissions(permissions);
  BLE2902* cccd = new BLE2902();
  cccd->setAccessPermissions(permissions);
  impl_->status->addDescriptor(cccd);

  // FIDO BLE Control Point Length: big-endian 512.
  uint8_t lengthValue[2] = {0x02, 0x00};
  BLECharacteristic* length = service->createCharacteristic(
      BLEUUID(kLengthUuid), BLECharacteristic::PROPERTY_READ);
  length->setValue(lengthValue, sizeof(lengthValue));
  length->setAccessPermissions(permissions);

  // Service Revision Bitfield: bit 0x20 = FIDO 2.0 revision 1.
  uint8_t revisionValue[1] = {0x20};
  BLECharacteristic* revision = service->createCharacteristic(
      BLEUUID(kRevisionUuid), BLECharacteristic::PROPERTY_READ);
  revision->setValue(revisionValue, sizeof(revisionValue));
  revision->setAccessPermissions(permissions);

  service->start();

  BLEAdvertising* advertising = impl_->server->getAdvertising();
  advertising->addServiceUUID(BLEUUID(static_cast<uint16_t>(0xFFFD)));
  advertising->setAppearance(0x0000);
  advertising->start();
  return true;
}

bool FidoBle::removeAllBonds() {
  int count = esp_ble_get_bond_device_num();
  if (count <= 0) {
    return true;
  }
  std::vector<esp_ble_bond_dev_t> devices(static_cast<size_t>(count));
  if (esp_ble_get_bond_device_list(&count, devices.data()) != ESP_OK) {
    return false;
  }
  for (int i = 0; i < count; ++i) {
    if (esp_ble_remove_bond_device(devices[i].bd_addr) != ESP_OK) {
      return false;
    }
  }
  return true;
}

void FidoBle::loop() {
  bool restart = false;
  uint32_t dropped = 0;
  std::queue<Request> pending;
  std::queue<uint8_t> droppedCommands;
  {
    std::lock_guard<std::mutex> lock(impl_->stateMutex);
    restart = impl_->restartAdvertising;
    impl_->restartAdvertising = false;
    dropped = impl_->droppedRequests;
    impl_->droppedRequests = 0;
    std::swap(pending, impl_->requests);
    std::swap(droppedCommands, impl_->droppedCommands);
  }
  // A disconnect with no active prompt leaves no queued CANCEL; clear pending
  // CTAP state here instead of from the BLE callback.
  if (impl_->disconnectCancel.exchange(false)) {
    impl_->auth.cancel();
  }
  if (restart) {
    BLEDevice::startAdvertising();
  }
  if (dropped != 0) {
    Serial.printf("BLE: request queue full, %u frame(s) dropped\n",
                  static_cast<unsigned>(dropped));
  }
  while (!droppedCommands.empty()) {
    const uint8_t cmd = droppedCommands.front();
    droppedCommands.pop();
    if (cmd == CMD_MSG) {
      const util::Bytes busy = {0x06};  // CTAP2_ERR_CHANNEL_BUSY
      sendResponse(CMD_MSG, busy);
    }
  }
  const bool completed = drainRequests(pending, impl_->disconnectCancel,
                                      [this](Request request) {
    util::SecureClearGuard clearPayload(request.payload);
    if (request.cmd == CMD_CANCEL || request.cancel) {
      // No reply on the status characteristic: a cancel closes the pending
      // prompt via the atomic flag and must not produce a second success.
      impl_->auth.cancel();
      return;
    }
    if (request.cmd == CMD_PING) {
      sendResponse(CMD_PING, request.payload);
      return;
    }
    if (request.cmd != CMD_MSG) {
      // KEEPALIVE from the client and unknown commands are outgoing-only or
      // unsupported; neither produces a response.
      return;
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
  });
  if (!completed) {
    clearRequestPayloads(pending);
    impl_->auth.cancel();
  }
  if (dropped != 0) {
    const util::Bytes error = {ctap::statusCode(ctap::Status::NOT_ALLOWED)};
    for (uint32_t i = 0; i < dropped; ++i) {
      sendResponse(CMD_ERROR, error);
    }
  }
  // Draw last: CTAP handlers use IdleGuard and would otherwise repaint over
  // the pairing screen or warning in the same loop iteration.
  if (impl_->ui != nullptr) {
    if (impl_->hidePasskey.exchange(false)) {
      impl_->ui->clearPairingPasskey();
    }
    if (impl_->showPasskey.exchange(false)) {
      impl_->ui->showPairingPasskey(impl_->passkey.exchange(0));
    }
    if (impl_->pairingFailed.exchange(false)) {
      impl_->ui->showStatus("Pairing failed - re-pair");
    }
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
