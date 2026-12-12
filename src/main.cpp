#include <Arduino.h>
#include <M5Unified.h>

#ifndef FIDO_SELFTEST
#include <esp_err.h>
#include <nvs_flash.h>

#include "ble/FidoBle.h"
#include "crypto/MbedTlsCrypto.h"
#include "fido2/Authenticator.h"
#include "settings/CredentialAccountManager.h"
#include "settings/Settings.h"
#include "storage/CredentialStore.h"
#include "storage/NvsStorageBackend.h"
#include "storage/StorageBackend.h"
#include "ui/M5Ui.h"
#include "ui/Ui.h"
#endif

#ifdef FIDO_SELFTEST
#include "crypto/MbedTlsCrypto.h"

namespace {

const char* runSelfTest() {
  crypto::MbedTlsCrypto crypto;

  // Step 1: CSPRNG and SHA-256.
  const util::Bytes randomBytes = crypto.random(32);
  if (randomBytes.size() != 32) {
    return "random";
  }
  const util::Bytes message = {0x01, 0x02, 0x03, 0x04};
  const util::Bytes hash32 = crypto.sha256(
      util::ByteSpan(message.data(), message.size()));
  if (hash32.size() != 32) {
    return "sha256";
  }

  // Step 2: generate an elliptic curve P-256 key pair.
  util::Bytes priv;
  util::Bytes pub;
  if (!crypto.p256KeyPair(priv, pub) || priv.size() != 32 ||
      pub.size() != 65 || pub[0] != 0x04) {
    return "p256KeyPair";
  }

  // Step 3: run ECDH P-256 with the freshly generated pair.
  util::Bytes shared;
  if (!crypto.ecdhP256(util::ByteSpan(priv.data(), priv.size()),
                       util::ByteSpan(pub.data(), pub.size()), shared) ||
      shared.size() != 32) {
    return "ecdhP256";
  }

  // Step 4: sign the SHA-256 digest with ECDSA P-256.
  util::Bytes sig;
  if (!crypto.ecdsaSignP256(util::ByteSpan(priv.data(), priv.size()),
                             util::ByteSpan(hash32.data(), hash32.size()), sig) ||
      sig.empty()) {
    return "ecdsaSignP256";
  }

  // Step 5: AES-GCM encrypt/decrypt a 16-byte payload with a 16-byte tag.
  const util::Bytes key(16, 0x2B);
  const util::Bytes iv(12, 0x9A);
  const util::Bytes plaintext(16, 0x5C);
  const util::Bytes ciphertext = crypto.aesGcmEncrypt(
      util::ByteSpan(key.data(), key.size()),
      util::ByteSpan(iv.data(), iv.size()), util::ByteSpan(),
      util::ByteSpan(plaintext.data(), plaintext.size()));
  if (ciphertext.size() != plaintext.size() + 16) {
    return "aesGcmEncrypt";
  }
  util::Bytes decrypted;
  if (!crypto.aesGcmDecrypt(
          util::ByteSpan(key.data(), key.size()),
          util::ByteSpan(iv.data(), iv.size()), util::ByteSpan(),
          util::ByteSpan(ciphertext.data(), ciphertext.size()), decrypted) ||
      decrypted != plaintext) {
    return "aesGcmDecrypt";
  }

  return nullptr;
}

}  // namespace
#endif

#ifndef FIDO_SELFTEST
namespace {

// Fail-closed fallback used when M5/M5Ui initialisation fails. It can never
// approve an operation or select an account.
class RejectingUi final : public ui::Ui {
 public:
  ui::UiResult confirmRegistration(const std::string&,
                                   const std::string&) override {
    Serial.println("FIDO: prompt unavailable (reject-only fallback)");
    return ui::UiResult::Rejected;
  }

  ui::UiResult confirmAuthentication(const std::string&,
                                     const std::string&) override {
    Serial.println("FIDO: prompt unavailable (reject-only fallback)");
    return ui::UiResult::Rejected;
  }

  int selectAccount(const std::vector<std::string>&) override {
    Serial.println("FIDO: account selection unavailable (reject-only fallback)");
    return ui::M5Ui::kAccountRejected;
  }

  void showStatus(const std::string&) override {
    Serial.println("FIDO: status suppressed (reject-only fallback)");
  }
};

// The authenticator binds its Ui& at construction, so the primary/fallback
// choice must be represented by an object whose lifetime starts before it.
// Until setup() confirms the display is usable, every call goes to the
// reject-only fallback.
class FallbackUi final : public ui::Ui {
 public:
  FallbackUi(ui::Ui& primary, ui::Ui& fallback)
      : primary_(primary), fallback_(fallback), usePrimary_(false) {}

  void usePrimary() { usePrimary_ = true; }

  ui::UiResult confirmRegistration(const std::string& rpId,
                                   const std::string& user) override {
    return active().confirmRegistration(rpId, user);
  }

  ui::UiResult confirmAuthentication(const std::string& rpId,
                                     const std::string& user) override {
    return active().confirmAuthentication(rpId, user);
  }

  int selectAccount(const std::vector<std::string>& names) override {
    return active().selectAccount(names);
  }

  void showStatus(const std::string& text) override {
    active().showStatus(text);
  }

  void showIdle() override { active().showIdle(); }

  void showPairingPasskey(uint32_t passkey) override {
    active().showPairingPasskey(passkey);
  }

  void clearPairingPasskey() override { active().clearPairingPasskey(); }

 private:
  ui::Ui& active() { return usePrimary_ ? primary_ : fallback_; }

  ui::Ui& primary_;
  ui::Ui& fallback_;
  bool usePrimary_;
};

crypto::MbedTlsCrypto cryptoEngine;
storage::NvsStorageBackend storageBackend;
storage::CredentialStore credentialStore(cryptoEngine, storageBackend);
settings::SettingsStore settingsStore(storageBackend);
settings::CredentialAccountManager accountManager(credentialStore);
ui::M5Ui m5Ui;
RejectingUi rejectingUi;
FallbackUi fallbackUi(m5Ui, rejectingUi);
fido2::Authenticator authenticator(cryptoEngine, credentialStore, fallbackUi);
fido_ble::FidoBle ble(authenticator);

// BLE must never be started unless persistent storage is usable: falling back
// to volatile storage would look like a working authenticator while silently
// losing credentials after a power cycle.
bool bleStarted = false;

}  // namespace
#endif

void setup() {
  M5.begin();

  // Hold the power rail on so the device stays alive on battery.
  pinMode(4, OUTPUT);
  digitalWrite(4, HIGH);

  Serial.begin(115200);

#ifndef FIDO_SELFTEST
  // NVS must be initialised before the backend opens its namespace. The
  // backend itself is a global, so only begin() can be deferred to setup().
  esp_err_t nvsStatus = nvs_flash_init();
  if (nvsStatus == ESP_ERR_NVS_NEW_VERSION_FOUND ||
      nvsStatus == ESP_ERR_NVS_NO_FREE_PAGES) {
    Serial.printf("FIDO: NVS init %s; keeping data, BLE disabled\n",
                  esp_err_to_name(nvsStatus));
  }
  if (nvsStatus != ESP_OK) {
    Serial.printf("FIDO: nvs_flash_init failed: %s; BLE disabled\n",
                  esp_err_to_name(nvsStatus));
    return;
  }
#endif

#ifdef FIDO_SELFTEST
  const char* failedStep = runSelfTest();
  if (failedStep != nullptr) {
    Serial.print("SELFTEST FAIL: ");
    Serial.println(failedStep);
  } else {
    Serial.println("SELFTEST OK");
  }
#else
  // Settings must only touch NVS after the backend is open. Enable it before
  // M5Ui::begin() so the saved orientation is applied to the first draw.
  const bool storageReady = storageBackend.begin();
  settingsStore.enable(storageReady);

  // M5Ui detects a missing/failed display and stays fail-closed; in that case
  // keep the reject-only UI selected and log the degraded state.
  m5Ui.begin(settingsStore, accountManager);
  if (m5Ui.ready()) {
    fallbackUi.usePrimary();
  } else {
    Serial.println("FIDO: M5 UI unavailable; reject-only fallback active");
  }
  ble.setUi(fallbackUi);

  if (!storageReady) {
    Serial.println("FIDO: NVS backend begin failed; BLE disabled");
    return;
  }
  ble.initRadio();
  if (!cryptoEngine.reseed()) {
    Serial.println("FIDO: DRBG reseed failed; BLE disabled");
    return;
  }
  if (!credentialStore.init()) {
    Serial.println("FIDO: credential store init failed; BLE disabled");
    return;
  }
  authenticator.markBootReady();
  const bool clearLegacyBonds = !settingsStore.bleBondsMigrated();
  if (!ble.begin(clearLegacyBonds)) {
    Serial.println("FIDO: legacy BLE bonds not removed; BLE disabled");
    return;
  }
  if (clearLegacyBonds && !settingsStore.saveBleBondsMigrated(true)) {
    Serial.println("FIDO: BLE bond migration flag not saved; will retry");
  }
  bleStarted = true;
#endif
}

void loop() {
  M5.update();
#ifndef FIDO_SELFTEST
  if (bleStarted) {
    ble.loop();
  }
  m5Ui.poll();
#endif
}
