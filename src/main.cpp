#include <Arduino.h>
#include <M5Unified.h>

#ifndef FIDO_SELFTEST
#include "ble/FidoBle.h"
#include "crypto/MbedTlsCrypto.h"
#include "fido2/Authenticator.h"
#include "storage/CredentialStore.h"
#include "storage/StorageBackend.h"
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

// TODO(Task 11): replace this with ui::M5Ui (display, A/B buttons, 30 s
// timeout and keepalive from the blocking confirmation screen). Never make
// this temporary implementation approve an operation.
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
    Serial.println("TODO(Task 11): account selection not available");
    return -1;
  }

  void showStatus(const std::string& text) override {
    Serial.println(text.c_str());
  }
};

crypto::MbedTlsCrypto crypto;
storage::MemoryStorageBackend storageBackend;
storage::CredentialStore credentialStore(crypto, storageBackend);
RejectingUi rejectingUi;
fido2::Authenticator authenticator(crypto, credentialStore, rejectingUi);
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
