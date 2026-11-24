#include <Arduino.h>
#include <M5Unified.h>

#ifndef FIDO_SELFTEST
#include "ble/FidoBle.h"
#include "crypto/MbedTlsCrypto.h"
#include "fido2/Authenticator.h"
#include "storage/CredentialStore.h"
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
  ui::UiResult confirmRegistration(const std::string& rpId,
                                   const std::string&) override {
    Serial.print("TODO(Task 11): registration prompt for ");
    Serial.println(rpId.c_str());
    return ui::UiResult::Rejected;
  }

  ui::UiResult confirmAuthentication(const std::string& rpId,
                                     const std::string&) override {
    Serial.print("TODO(Task 11): authentication prompt for ");
    Serial.println(rpId.c_str());
    return ui::UiResult::Rejected;
  }

  int selectAccount(const std::vector<std::string>&) override {
    Serial.println("FIDO: account selection not available");
    return ui::M5Ui::kAccountRejected;
  }

  void showStatus(const std::string& text) override {
    Serial.println(text.c_str());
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

 private:
  ui::Ui& active() { return usePrimary_ ? primary_ : fallback_; }

  ui::Ui& primary_;
  ui::Ui& fallback_;
  bool usePrimary_;
};

crypto::MbedTlsCrypto crypto;
storage::MemoryStorageBackend storageBackend;
storage::CredentialStore credentialStore(crypto, storageBackend);
ui::M5Ui m5Ui;
RejectingUi rejectingUi;
FallbackUi fallbackUi(m5Ui, rejectingUi);
fido2::Authenticator authenticator(crypto, credentialStore, fallbackUi);
fido_ble::FidoBle ble(authenticator);

}  // namespace
#endif

void setup() {
  M5.begin();

  // Hold the power rail on so the device stays alive on battery.
  pinMode(4, OUTPUT);
  digitalWrite(4, HIGH);

  Serial.begin(115200);

#ifdef FIDO_SELFTEST
  const char* failedStep = runSelfTest();
  if (failedStep != nullptr) {
    Serial.print("SELFTEST FAIL: ");
    Serial.println(failedStep);
  } else {
    Serial.println("SELFTEST OK");
  }
#else
  // M5Ui detects a missing/failed display and stays fail-closed; in that case
  // keep the reject-only UI selected and log the degraded state.
  m5Ui.begin();
  if (m5Ui.ready()) {
    fallbackUi.usePrimary();
  } else {
    Serial.println("FIDO: M5 UI unavailable; reject-only fallback active");
  }

  // TODO(Task 12): replace MemoryStorageBackend with the NVS-backed
  // implementation so credentials survive a power cycle.
  if (!credentialStore.init()) {
    Serial.println("FIDO: credential store init failed");
  }
  ble.begin();
#endif
}

void loop() {
  M5.update();
#ifndef FIDO_SELFTEST
  ble.loop();
#endif
}
