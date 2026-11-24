# M5StickC Plus 2 FIDO2 BLE Authenticator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Прошивка M5StickC Plus 2, работающая как FIDO2/WebAuthn-аутентификатор через стандартный FIDO BLE GATT-транспорт для Chrome на Windows/Android.

**Architecture:** Чистые C++-модули (CBOR, фрейминг, CTAP2, хранилище, крипто-обёртки) тестируются нативно; Arduino-слой (BLE GATT, M5Unified UI, main) подключает их к железу. Код uru-card используется только как справочник по протоколу, не копируется целиком.

**Tech Stack:** PlatformIO + Arduino for ESP32 (`espressif32@6.7.0`), M5Unified, Arduino BLE, mbedTLS, Unity (native tests).

**Spec:** `docs/superpowers/specs/2026-11-24-m5stick-fido2-ble-design.md`

## Global Constraints

- `platform = espressif32@6.7.0`, `board = m5stick-c`, `framework = arduino`, `monitor_speed = 115200`, `upload_speed = 1500000`.
- `build_flags = -DBOARD_HAS_PSRAM -mfix-esp32-psram-cache-issue`, `lib_deps = M5Unified=https://github.com/m5stack/M5Unified`.
- GPIO: HOLD=4 (удерживать HIGH в `setup()`), BUTTON_A=37, BUTTON_B=39, BUTTON_C=35, buzzer=2.
- BLE: сервис `0xFFFD`; CP `F1D0FFF1-DEAA-ECEE-B42F-C9BA7ED623BB`; Status `F1D0FFF2-DEAA-ECEE-B42F-C9BA7ED623BB`; Length `F1D0FFF3-DEAA-ECEE-B42F-C9BA7ED623BB`; Revision `F1D0FFF4-DEAA-ECEE-B42F-C9BA7ED623BB`; revision value `0x20`.
- Команды транспорта: PING `0x81`, KEEPALIVE `0x82`, MSG `0x83`, CANCEL `0xBE`, ERROR `0xBF`. Кадр KEEPALIVE: `0x82 || status`, где `0x01 = PROCESSING`, `0x02 = UPNEEDED`.
- `getInfo`: `versions=["FIDO_2_0"]`, `transports=["ble"]`, `algorithms=[{"type":"public-key","alg":-7}]`, `pinUvAuthProtocols=[1]`, `plat=false`, `rk=true`, `up=true`, AAGUID 16 байт.
- Ключи CTAP2 CBOR: makeCredential `0x01..0x09`, getAssertion `0x01..0x07`, clientPIN `0x01..0x06`, getInfo `0x01..0x0A`.
- Тайм-аут подтверждения пользователя: 30 с, затем `CTAP2_ERR_USER_ACTION_TIMEOUT (0x2F)`.
- В production-сборке не логировать PIN, PIN-токены, приватные ключи.
- Никаких Arduino-типов (`String`) в `src/util`, `src/cbor`, `src/ble/FidoFraming.*`, `src/ctap`, `src/storage`, `src/crypto`, `src/fido2`, `src/ui/Ui.h` — только `std::` и собственные типы, чтобы модули компилировались в native-тестах.

## Review Focus

- `excludeList`, содержащий self-contained credential ID: должен вернуть `CTAP2_ERR_CREDENTIAL_EXCLUDED (0x19)` — тест в Task 7.
- Несовпадение RP ID при `getAssertion`: подпись не создаётся, возвращается `CTAP2_ERR_INVALID_CREDENTIAL (0x22)` — тест в Task 8.
- Исчерпание попыток PIN: после 8 неверных попыток `PIN_BLOCKED (0x32)` до `reset` — тест в Task 9.
- Фрагментация: continuation-кадры с seq по модулю 0x80, кадр больше `CONTROL_POINT_LENGTH` отвергается — тест в Task 3.
- Отмена/тайм-аут: без нажатия кнопки операция не подтверждается, `CANCEL` прерывает ожидание — тест в Task 11.

## File Structure

- `platformio.ini` — три env: firmware, `selftest`, `native`.
- `src/main.cpp` — инициализация M5/HOLD, запуск UI/BLE/Authenticator, ветка `#ifdef FIDO_SELFTEST`.
- `src/util/Bytes.h` — `ByteSpan`, `Bytes`, helper-функции.
- `src/cbor/Cbor.h`, `src/cbor/Cbor.cpp` — минимальные reader/writer без аллокаций в writer.
- `src/crypto/Crypto.h` — абстрактный интерфейс криптографии.
- `src/crypto/MbedTlsCrypto.h`, `src/crypto/MbedTlsCrypto.cpp` — реализация на mbedTLS.
- `src/storage/StorageBackend.h` — абстрактный NVS-бэкенд + in-memory бэкенд для тестов.
- `src/storage/CredentialStore.h`, `src/storage/CredentialStore.cpp` — device secret, записи, PIN, signCount.
- `src/ui/Ui.h` — абстрактный UI + результат подтверждения.
- `src/ui/M5Ui.h`, `src/ui/M5Ui.cpp` — экран M5Unified, кнопки, 30-секундный тайм-аут.
- `src/ctap/Types.h` — `Status`, структуры запросов, константы.
- `src/ctap/Ctap.h`, `src/ctap/Ctap.cpp` — разбор запроса, dispatch, кодирование ошибки.
- `src/ctap/GetInfo.cpp`, `src/ctap/MakeCredential.cpp`, `src/ctap/GetAssertion.cpp`, `src/ctap/ClientPin.cpp` — обработчики команд.
- `src/fido2/Authenticator.h`, `src/fido2/Authenticator.cpp` — состояние аутентификатора, вызов обработчиков.
- `src/ble/FidoFraming.h`, `src/ble/FidoFraming.cpp` — сборка/разбиение кадров, без BLE-зависимостей.
- `src/ble/FidoBle.h`, `src/ble/FidoBle.cpp` — GATT-сервис, advertising, security, keepalive.
- `tests/test_all.cpp` — все native-тесты (включают нужные `.cpp` напрямую).
- `tests/support/Fakes.h` — `FakeCrypto`, `MemoryStorageBackend`, `FakeUi`.
- `README.md` — сборка, прошивка, сопряжение, ограничения безопасности.

---

### Task 1: Каркас проекта и инструменты

**Files:**
- Create: `platformio.ini`, `src/main.cpp`, `tests/test_all.cpp`, `README.md`, `.gitignore`

**Interfaces:**
- Produces: PlatformIO env `native` (Unity, `test_build_project_src = false`), env `m5stack-stickc-plus2`, env `selftest` (`-DFIDO_SELFTEST`).

- [ ] **Step 1: Установить PlatformIO**

Run: `python -m pip install platformio`
Expected: `pio --version` печатает версию без ошибки.

- [ ] **Step 2: Инициализировать репозиторий**

Run: `git init`
Expected: `.git/` создан, `git status` работает.

- [ ] **Step 3: Написать `platformio.ini`**

Три env с точными значениями из Global Constraints. `[env:native]`: `platform = native`, `test_framework = unity`, `test_build_project_src = false`, `build_flags = -std=gnu++17`. `[env:selftest]` копирует firmware env и добавляет `-DFIDO_SELFTEST`.

- [ ] **Step 4: Написать минимальный `src/main.cpp`**

В `setup()`: `M5.begin()`, `pinMode(4, OUTPUT); digitalWrite(4, HIGH);` (удержание питания), `Serial.begin(115200)`. Под `#ifdef FIDO_SELFTEST` печатать `SELFTEST PLACEHOLDER` и не запускать приложение. В `loop()`: `M5.update()`.

- [ ] **Step 5: Написать каркас native-теста**

`tests/test_all.cpp` с одним тестом `test_harness_alive`, проверяющим `TEST_ASSERT_EQUAL_INT(2, 1 + 1)`.

- [ ] **Step 6: Проверить native-тест**

Run: `pio test -e native -v`
Expected: PASS, 1 test.

- [ ] **Step 7: Проверить сборку прошивки**

Run: `pio run -e m5stack-stickc-plus2`
Expected: `SUCCESS`, без ошибок компиляции.

- [ ] **Step 8: Написать каркас `README.md` и `.gitignore`**

README: назначение, честное предупреждение «не YubiKey по аппаратной защите», места для последующих разделов. `.gitignore`: `.pio/`, `.vscode/`, `.DS_Store`.

- [ ] **Step 9: Commit**

```bash
git add platformio.ini src/main.cpp tests/test_all.cpp README.md .gitignore
git commit -m "chore: scaffold PlatformIO project and native test harness"
```

---

### Task 2: Типы данных и CBOR-кодек

**Files:**
- Create: `src/util/Bytes.h`, `src/cbor/Cbor.h`, `src/cbor/Cbor.cpp`
- Modify: `tests/test_all.cpp`

**Interfaces:**
- Produces:
  - `util::ByteSpan { const uint8_t* data; size_t size; }`, `util::Bytes = std::vector<uint8_t>`, `util::toBytes(ByteSpan) -> Bytes`.
  - `cbor::Type { Uint, Nint, Bytes, Text, Array, Map, Bool, Null }`.
  - `cbor::Reader(util::ByteSpan)`, методы `next(Type&)`, `readUint(uint64_t&)`, `readInt(int64_t&)`, `readBytes(ByteSpan&)`, `readText(ByteSpan&)`, `readBool(bool&)`, `enterArray(size_t&)`, `enterMap(size_t&)`, `skip()`, `done()`.
  - `cbor::Writer(uint8_t* out, size_t cap)`, методы `writeUint(uint64_t)`, `writeInt(int64_t)`, `writeBytes(ByteSpan)`, `writeText(ByteSpan)`, `writeBool(bool)`, `writeNull()`, `beginArray(size_t)`, `beginMap(size_t)`, `result() -> ByteSpan`. Все возвращают `bool`.

- [ ] **Step 1: Написать тесты CBOR**

В `tests/test_all.cpp` добавить тесты: `test_cbor_unsigned_boundaries` (0, 23, 24, 255, 256), `test_cbor_negative_boundaries` (-1, -24, -25), `test_cbor_bytes_and_text` (64-байтовый массив, `"example.com"`), `test_cbor_nested_map` (`{1: [2, 3], 4: h'0102'}`), `test_cbor_rejects_malformed` (усечённый item, indefinite-length), `test_cbor_writer_overflow` (capacity 2, записать 300 байт → false).

- [ ] **Step 2: Прогнать тесты до реализации**

Run: `pio test -e native -v`
Expected: FAIL, `cbor/...h: No such file or directory`.

- [ ] **Step 3: Реализовать `util/Bytes.h` и CBOR-кодек**

Без аллокаций в Writer, без indefinite-length, `uint64_t` для unsigned, `int64_t` для negative (`-1 - n`).

- [ ] **Step 4: Прогнать тесты**

Run: `pio test -e native -v`
Expected: PASS, все тесты CBOR.

- [ ] **Step 5: Commit**

```bash
git add src/util/Bytes.h src/cbor tests/test_all.cpp
git commit -m "feat: add CBOR reader/writer with native tests"
```

---

### Task 3: Фрейминг FIDO BLE

**Files:**
- Create: `src/ble/FidoFraming.h`, `src/ble/FidoFraming.cpp`
- Modify: `tests/test_all.cpp`

**Interfaces:**
- Produces:
  - Константы `fido_ble::CMD_PING=0x81`, `CMD_KEEPALIVE=0x82`, `CMD_MSG=0x83`, `CMD_CANCEL=0xBE`, `CMD_ERROR=0xBF`, `CONTROL_POINT_LENGTH=512`, `MAX_MESSAGE_SIZE=4096`.
  - `fido_ble::FrameAssembler(size_t maxMessageSize = MAX_MESSAGE_SIZE)` с методами `bool init(util::ByteSpan)`, `bool append(util::ByteSpan)`, `bool complete() const`, `uint8_t cmd() const`, `util::Bytes payload() const`, `void reset()`.
  - `fido_ble::splitFrame(uint8_t cmd, util::ByteSpan payload, size_t frameSize) -> util::Bytes` — объединяет initiating + continuation кадры в один буфер для теста (фрагменты идут подряд).

- [ ] **Step 1: Написать тесты фрейминга**

Тесты: `test_frame_single_init` (cmd MSG, 3 байта payload → complete, payload совпадает), `test_frame_multi_fragment` (payload 700 байт, frameSize 20 → complete, сборка верная), `test_frame_seq_wrap` (40 фрагментов, seq должен пройти 0x7f→0), `test_frame_reject_oversize` (заявленная длина > MAX_MESSAGE_SIZE → init false), `test_frame_reject_bad_continuation` (append до init, неверный seq → false), `test_frame_split_roundtrip` (splitFrame → assemble → исходные cmd/payload, включая длину ровно 512).

- [ ] **Step 2: Прогнать тесты до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать сборку/разбиение кадров**

Init-кадр: `0x80 | cmd`, длина big-endian в байтах 1-2, данные с байта 3. Продолжение: seq в байте 0 (0..0x7f, wrap), данные с байта 1. seq увеличивается на 1 для каждого continuation-кадра и берётся по модулю 0x80.

- [ ] **Step 4: Прогнать тесты**

Run: `pio test -e native -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ble/FidoFraming.h src/ble/FidoFraming.cpp tests/test_all.cpp
git commit -m "feat: add FIDO BLE frame assembler and splitter"
```

---

### Task 4: Криптографические обёртки и device self-test

**Files:**
- Create: `src/crypto/Crypto.h`, `src/crypto/MbedTlsCrypto.h`, `src/crypto/MbedTlsCrypto.cpp`, `tests/support/Fakes.h`
- Modify: `src/main.cpp`, `tests/test_all.cpp`

**Interfaces:**
- Produces:
  - `crypto::Crypto` с виртуальными методами: `random(size_t) -> Bytes`, `sha256(ByteSpan) -> Bytes`, `aesGcmEncrypt(ByteSpan key, ByteSpan iv, ByteSpan aad, ByteSpan plaintext) -> Bytes` (ciphertext||16-byte tag), `aesGcmDecrypt(...) -> bool` с out-параметром `Bytes&`, `p256KeyPair(Bytes& priv, Bytes& pub)`, `ecdhP256(ByteSpan priv, ByteSpan peerPub, Bytes& shared) -> bool`, `ecdsaSignP256(ByteSpan priv, ByteSpan hash32, Bytes& sigDer) -> bool`. Публичный ключ — 65 байт uncompressed, приватный — 32 байт big-endian.
  - `crypto::MbedTlsCrypto` реализует интерфейс.
  - `tests/support/Fakes.h`: `FakeCrypto` (детерминированные `random`, `sha256` через простой хэш-заместитель, AES-GCM как XOR с повторяемым ключом, ECDSA как concat(priv, hash)) — только для native-тестов логики.

- [ ] **Step 1: Написать тест интерфейса**

`test_crypto_fake_contract`: `FakeCrypto::random(32)` возвращает 32 байта, `aesGcmEncrypt` + `aesGcmDecrypt` восстанавливают plaintext, `ecdsaSignP256` возвращает непустую подпись.

- [ ] **Step 2: Прогнать тест до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать `Crypto.h` и `FakeCrypto`**

Реальные вызовы mbedTLS пока не нужны для native-теста.

- [ ] **Step 4: Реализовать `MbedTlsCrypto` и self-test в `main.cpp`**

Под `#ifdef FIDO_SELFTEST`: сгенерировать P-256 пару, ECDH с той же парой, подписать SHA256 из 32 байт, зашифровать/расшифровать 16 байт AES-GCM; напечатать `SELFTEST OK` или `SELFTEST FAIL: <step>`.

- [ ] **Step 5: Прогнать native-тест**

Run: `pio test -e native -v`
Expected: PASS.

- [ ] **Step 6: Собрать и запустить self-test на устройстве**

Run: `pio run -e selftest -t upload -t monitor`
Expected: в логе `SELFTEST OK`; при подключённом устройстве. Если устройства нет — только `pio run -e selftest` и зафиксировать в README, что монитор требует железа.

- [ ] **Step 7: Commit**

```bash
git add src/crypto tests src/main.cpp
git commit -m "feat: add crypto interface, mbedTLS implementation and device self-test"
```

---

### Task 5: Хранилище и self-contained credential ID

**Files:**
- Create: `src/storage/StorageBackend.h`, `src/storage/CredentialStore.h`, `src/storage/CredentialStore.cpp`
- Modify: `tests/test_all.cpp`

**Interfaces:**
- Produces:
  - `storage::StorageBackend` с `bool read(const char* key, util::Bytes&)`, `bool write(const char* key, util::ByteSpan)`, `bool erase(const char* key)`, `bool eraseAll()`.
  - `storage::MemoryStorageBackend` реализует интерфейс (для тестов).
  - `storage::CredentialRecord { util::Bytes credentialId; util::Bytes privateKey; std::string rpId; std::string userName; std::string userDisplayName; util::Bytes userId; uint32_t signCount; bool discoverable; }`.
  - `storage::CredentialStore(Crypto&, StorageBackend&)` с методами: `bool init()`, `util::Bytes makeCredentialId(ByteSpan privateKey)`, `bool unwrapCredentialId(ByteSpan id, Bytes& privateKey)`, `bool save(const CredentialRecord&)`, `bool loadByCredentialId(ByteSpan, CredentialRecord&)`, `bool findByRpId(const std::string&, std::vector<CredentialRecord>&)`, `bool updateSignCount(ByteSpan id, uint32_t)`, `bool setPin(ByteSpan pin)`, `bool verifyPin(ByteSpan pin)` (увеличивает счётчик ошибок), `uint8_t pinRetries() const`, `bool pinBlocked() const`, `bool factoryReset()`.
  - Формат self-contained ID: `0x01 || version(1) || IV(12) || AES-GCM(privateKey || rpIdHash[0..7]) || tag(16)`, ключ — device secret.

- [ ] **Step 1: Написать тесты хранилища**

Тесты: `test_credential_id_roundtrip` (unwrap(make(k)) == k), `test_credential_id_tamper` (изменить 1 байт ID → unwrap false), `test_save_load_resident` (save → loadByCredentialId → поля совпадают), `test_find_by_rp_id` (две записи одного RP и одна другого → порядок и количество), `test_pin_retry_lock` (8 раз verifyPin("wrong") → false, pinBlocked()==true, pinRetries()==0), `test_factory_reset_clears_all`.

- [ ] **Step 2: Прогнать тесты до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать `CredentialStore`**

`init()` создаёт device secret при первом запуске. Хранить записи в NVS под ключами `cred_<index>` и счётчик в `cred_count`. PIN хранить как SHA256(pin), зашифрованный device secret.

- [ ] **Step 4: Прогнать тесты**

Run: `pio test -e native -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/storage tests/test_all.cpp
git commit -m "feat: add encrypted credential storage and self-contained credential IDs"
```

---

### Task 6: CTAP2 типы, dispatch и getInfo

**Files:**
- Create: `src/ctap/Types.h`, `src/ctap/Ctap.h`, `src/ctap/Ctap.cpp`, `src/ctap/GetInfo.cpp`, `src/fido2/Authenticator.h`, `src/ui/Ui.h`
- Modify: `tests/test_all.cpp`

**Interfaces:**
- Consumes: `cbor::Reader/Writer`, `util::Bytes`, `storage::CredentialStore`, `crypto::Crypto`.
- Produces:
  - `ctap::Status` (0x00 OK, 0x01 INVALID_COMMAND, 0x02 INVALID_PARAMETER, 0x12 INVALID_CBOR, 0x14 MISSING_PARAMETER, 0x19 CREDENTIAL_EXCLUDED, 0x22 INVALID_CREDENTIAL, 0x26 UNSUPPORTED_ALGORITHM, 0x28 KEY_STORE_FULL, 0x2B UNSUPPORTED_OPTION, 0x2D KEEPALIVE_CANCEL, 0x2E NO_CREDENTIALS, 0x2F USER_ACTION_TIMEOUT, 0x30 NOT_ALLOWED, 0x31 PIN_INVALID, 0x32 PIN_BLOCKED, 0x33 PIN_AUTH_INVALID, 0x35 PIN_NOT_SET, 0x36 PIN_REQUIRED, 0x3B UP_REQUIRED).
  - `ctap::MakeCredentialRequest`, `GetAssertionRequest`, `ClientPinRequest` (поля: см. Global Constraints по ключам CBOR; `clientDataHash` — 32 байта; `algorithms` — `std::vector<int64_t>`; `excludeList`/`allowList` — `std::vector<Bytes>`; флаги `rk`, `uv`, `up`, `pinUvAuthProtocol`, `pinUvAuthParam`).
  - `ctap::dispatch(util::ByteSpan request, util::Bytes& response, fido2::Authenticator&) -> Status`.
  - `ui::UiResult { Approved, Rejected, Timeout }`, `constexpr uint32_t ui::UI_TIMEOUT_MS = 30000`, абстрактный `ui::Ui` с точными сигнатурами: `UiResult confirmRegistration(const std::string& rpId, const std::string& user)`, `UiResult confirmAuthentication(const std::string& rpId, const std::string& user)`, `int selectAccount(const std::vector<std::string>& names)`, `void showStatus(const std::string& text)`.
  - `fido2::Authenticator(crypto::Crypto&, storage::CredentialStore&, ui::Ui&)` с публичными сигнатурами `Status makeCredential(const ctap::MakeCredentialRequest&, util::Bytes& response)`, `Status getAssertion(const ctap::GetAssertionRequest&, util::Bytes& response)`, `Status getNextAssertion(util::Bytes& response)`, `Status clientPin(const ctap::ClientPinRequest&, util::Bytes& response)`, `Status getInfo(util::Bytes& response)`, `Status reset()`, `void cancel()`. Реализации добавляются в Tasks 7-9.

- [ ] **Step 1: Написать тесты dispatch/getInfo**

`test_dispatch_getinfo`: запрос `0x04` → OK, ответ содержит `versions=["FIDO_2_0"]`, `transports=["ble"]`, AAGUID длиной 16, `alg=-7`. `test_dispatch_unknown_command`: `0x7F` → `INVALID_COMMAND`. `test_dispatch_invalid_cbor`: мусор → `INVALID_CBOR`. `test_dispatch_missing_parameter`: `makeCredential` без `clientDataHash` → `MISSING_PARAMETER`.

- [ ] **Step 2: Прогнать тесты до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать типы, каркас Authenticator и getInfo**

`getInfo` возвращает только объявленные в Global Constraints опции; `FIDO_2_1` не выдаётся.

- [ ] **Step 4: Прогнать тесты**

Run: `pio test -e native -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ctap src/fido2 src/ui/Ui.h tests/test_all.cpp
git commit -m "feat: add CTAP2 dispatch, getInfo and authenticator skeleton"
```

---

### Task 7: authenticatorMakeCredential

**Files:**
- Create: `src/ctap/MakeCredential.cpp`
- Modify: `src/fido2/Authenticator.cpp`, `tests/test_all.cpp`

**Interfaces:**
- Consumes: `ctap::MakeCredentialRequest`, `storage::CredentialStore`, `crypto::Crypto`, `ui::Ui`.
- Produces: `Status fido2::Authenticator::makeCredential(const ctap::MakeCredentialRequest&, util::Bytes& response)` — `response` — CBOR без байта статуса.

- [ ] **Step 1: Написать тесты makeCredential**

`test_makecredential_resident`: rk=true → запись в store, в authData флаг AT, response содержит fmt="packed", attStmt без x5c. `test_makecredential_nonresident`: rk=false → запись не сохранена, credential ID распаковывается. `test_makecredential_exclude_list`: excludeList содержит ранее созданный non-resident ID → `CREDENTIAL_EXCLUDED`. `test_makecredential_unsupported_alg`: algorithms=[-8] → `UNSUPPORTED_ALGORITHM`. `test_makecredential_rejected_by_user`: FakeUi возвращает Rejected → статус операции denial и никакой записи. `test_makecredential_store_full`: 25 записей, 26-я → `KEY_STORE_FULL`.

- [ ] **Step 2: Прогнать тесты до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать makeCredential**

Проверка `clientDataHash.size()==32`, выбор ES256, генерация ключа, `excludeList`, подтверждение UI, сборка authData (rpIdHash || flags || signCount || AAGUID || credIdLen || credId || COSE публичный ключ), подпись DER.

- [ ] **Step 4: Прогнать тесты**

Run: `pio test -e native -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ctap/MakeCredential.cpp src/fido2/Authenticator.cpp tests/test_all.cpp
git commit -m "feat: implement authenticatorMakeCredential"
```

---

### Task 8: authenticatorGetAssertion и getNextAssertion

**Files:**
- Create: `src/ctap/GetAssertion.cpp`
- Modify: `src/fido2/Authenticator.cpp`, `tests/test_all.cpp`

**Interfaces:**
- Produces: `Status fido2::Authenticator::getAssertion(const ctap::GetAssertionRequest&, util::Bytes&)`, `Status fido2::Authenticator::getNextAssertion(util::Bytes&)`, `void fido2::Authenticator::cancel()`. Внутреннее состояние: `pendingAssertions_` (вектор записей) и `pendingIndex_`; сбрасывается в `cancel()` и при новой `getAssertion`.

- [ ] **Step 1: Написать тесты getAssertion**

`test_getassertion_by_allow_list`: не-discoverable ID из allowList → подпись, `authData` содержит UP. `test_getassertion_rp_id_mismatch` → `INVALID_CREDENTIAL`. `test_getassertion_resident_by_rp`: rk-запись найдена без allowList. `test_getassertion_multiple_accounts`: две записи RP → первый ответ с `numberOfCredentials=2`, `getNextAssertion` возвращает вторую, третий вызов → `NOT_ALLOWED`. `test_getassertion_no_credentials` → `NO_CREDENTIALS`. `test_getassertion_sign_count_increments`: повторный вызов увеличивает signCount.

- [ ] **Step 2: Прогнать тесты до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать getAssertion/getNextAssertion/cancel**

Подтверждение через `Ui::confirmAuthentication` для каждой выдачи; `uv` требует валидный pinUvAuthToken (проверка в Task 9); `numberOfCredentials` и `userSelected` кодируются в ответе.

- [ ] **Step 4: Прогнать тесты**

Run: `pio test -e native -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ctap/GetAssertion.cpp src/fido2/Authenticator.cpp tests/test_all.cpp
git commit -m "feat: implement getAssertion and getNextAssertion"
```

---

### Task 9: authenticatorClientPIN и reset

**Files:**
- Create: `src/ctap/ClientPin.cpp`
- Modify: `src/fido2/Authenticator.cpp`, `tests/test_all.cpp`

**Interfaces:**
- Produces: `Status fido2::Authenticator::clientPin(const ctap::ClientPinRequest&, util::Bytes&)`, `Status fido2::Authenticator::reset()`. PIN/UV token — 16 байт, живёт до `reset`/перезапуска; `pinUvAuthToken` выставляется только после успешной проверки PIN.

- [ ] **Step 1: Написать тесты clientPIN/reset**

`test_clientpin_get_retries`: начальное значение 8. `test_clientpin_set_and_get_token`: setPIN → getKeyAgreement → getPINToken с корректным `pinUvAuthParam` → token непустой. `test_clientpin_wrong_pin_invalid`: неверный PIN → `PIN_INVALID`, retries уменьшается. `test_clientpin_blocked`: 8 ошибок → `PIN_BLOCKED`, корректный PIN тоже отвергается. `test_clientpin_not_set`: getPINToken без PIN → `PIN_NOT_SET`. `test_reset_clears_keys_and_pin`: reset → store пуст, pinRetries==8.

- [ ] **Step 2: Прогнать тесты до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать clientPIN и reset**

(subcommand 0x01 getPINRetries, 0x02 getKeyAgreement, 0x03 setPIN, 0x04 changePIN, 0x05 getPINToken). PIN ≥ 4 байт, иначе `PIN_POLICY_VIOLATION (0x37)` — добавить код в `Status`. `reset` требует подтверждения UI.

- [ ] **Step 4: Прогнать тесты**

Run: `pio test -e native -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ctap/ClientPin.cpp src/fido2/Authenticator.cpp src/ctap/Types.h tests/test_all.cpp
git commit -m "feat: implement clientPIN and factory reset"
```

---

### Task 10: BLE GATT-транспорт

**Files:**
- Create: `src/ble/FidoBle.h`, `src/ble/FidoBle.cpp`
- Modify: `src/main.cpp`, `README.md`

**Interfaces:**
- Consumes: `fido2::Authenticator`, `fido_ble::FrameAssembler/splitFrame`.
- Produces: `fido_ble::FidoBle(fido2::Authenticator&)` с `void begin()`, `void loop()`, `void notifyFrame(util::ByteSpan frame)` (используется для ответов/keepalive).

- [ ] **Step 1: Написать integration-тест на устройство (manual)**

Добавить в README чек-лист: после прошивки устройство видно как `M5Stick FIDO2`, сервис `0xFFFD`, запись в CP с PING-кадром возвращает тот же payload в Status.

- [ ] **Step 2: Реализовать GATT-сервис**

Создать сервис и 4 характеристики с UUID из Global Constraints; Length = 512 big-endian (`0x02 0x00`); Revision = `{0x20}`; CCPС 0x2902 для Status. `BLEDevice::setEncryptionLevel(ESP_BLE_SEC_ENCRYPT_MITM)`, security callbacks, advertising с service UUID, restart advertising on disconnect.

- [ ] **Step 3: Реализовать обработку writes**

`onWrite`: `init()`/`append()`; по `complete()` — `MSG` → `ctap::dispatch`, ответ `status || CBOR`, `splitFrame` и `notifyFrame`; `PING` → эхо; `CANCEL` → `auth.cancel()`; `KEEPALIVE` → отправка кадра `0x82 || 0x01/0x02` из `loop()` во время ожидания UI.

- [ ] **Step 4: Проверить сборку и ручной тест**

Run: `pio run -e m5stack-stickc-plus2 -t upload -t monitor`
Expected: лог подключения, PING-эхо через nRF Connect, а регистрация/аутентификация на `webauthn.me` приводит к подписи.

- [ ] **Step 5: Commit**

```bash
git add src/ble/FidoBle.h src/ble/FidoBle.cpp src/main.cpp README.md
git commit -m "feat: add FIDO BLE GATT transport"
```

---

### Task 11: UI на M5Unified

**Files:**
- Create: `src/ui/M5Ui.h`, `src/ui/M5Ui.cpp`
- Modify: `src/main.cpp`, `tests/test_all.cpp`

**Interfaces:**
- Implements: `ui::Ui`.
- Produces: `ui::M5Ui` с методом `void begin()` и реализациями `confirmRegistration(const std::string&, const std::string&)`, `confirmAuthentication(const std::string&, const std::string&)`, `selectAccount(const std::vector<std::string>&)`, `showStatus(const std::string&)`.

- [ ] **Step 1: Написать тест контракта UI**

`test_ui_timeout_and_cancel`: `FakeUi` с `Timeout` и `Rejected` не вызывает колбэк подтверждения; константа `ui::UI_TIMEOUT_MS = 30000` определена в `src/ui/Ui.h` и проверяется в тесте через `static_assert`.

- [ ] **Step 2: Прогнать тест до реализации**

Run: `pio test -e native -v`
Expected: FAIL.

- [ ] **Step 3: Реализовать M5Ui**

Экраны из спецификации; A = подтвердить, B = отклонить, C (долгое нажатие) = power off через `digitalWrite(4, LOW)`; `M5.Display` + M5Unified buttons; `millis()`-based timeout; `selectAccount` перебирает A/B по списку.

- [ ] **Step 4: Проверить на устройстве**

Run: `pio run -e m5stack-stickc-plus2 -t upload -t monitor`
Expected: при регистрации на экране `Register <rpId>?`, A подтверждает, B отклоняет, 30 с без нажатия → timeout в логе.

- [ ] **Step 5: Commit**

```bash
git add src/ui/M5Ui.h src/ui/M5Ui.cpp src/main.cpp tests/test_all.cpp
git commit -m "feat: add M5Stick display and button UI"
```

---

### Task 12: Финальная интеграция и документация

**Files:**
- Modify: `src/main.cpp`, `src/ctap/Ctap.cpp`, `tests/test_all.cpp`, `README.md`, `platformio.ini`
- Create: `tools/ctap_probe.py`

**Interfaces:**
- Consumes: всё из предыдущих задач.
- Produces: `tools/ctap_probe.py` — Python-скрипт через `bleak`, который подключается к `M5Stick FIDO2`, читает Length/Revision и шлёт `getInfo`, печатая CBOR-ответ; служит воспроизводимым smoke-тестом без браузера.

- [ ] **Step 1: Добавить `authenticatorSelection` и связать main.cpp**

Сначала добавить в `tests/test_all.cpp` тест `test_dispatch_selection`: запрос `0x0B` → OK, FakeUi получил `showStatus("Select device")`. Затем в `ctap::dispatch` обработать код `0x0B` (`authenticatorSelection`) соответствующим образом. Это закрывает пункт спецификации без объявления `FIDO_2_1`. Наконец в `setup()`: M5/HOLD → Crypto → StorageBackend(NVS) → CredentialStore → Ui → Authenticator → FidoBle::begin(); в `loop()`: `M5.update()`, `FidoBle::loop()`.

- [ ] **Step 2: Добавить `tools/ctap_probe.py`**

Зависимость: `python -m pip install bleak`. Скрипт подключается по BLE, читает `F1D0FFF3`/`F1D0FFF4`, отправляет `MSG`-кадр с `0x04`, печатает hex ответа и ожидаемые значения `versions`, `transports`, `alg`. Проверка: `python tools/ctap_probe.py` → `FIDO_2_0`, `ble`, `-7` в выводе.

- [ ] **Step 3: Прогнать все native-тесты**

Run: `pio test -e native -v`
Expected: PASS, все тесты из Tasks 2-11.

- [ ] **Step 4: Провести полный браузерный сценарий**

Run: прошить, сопрячь, открыть `webauthn.me`, зарегистрировать passkey (`rk=true`), аутентифицироваться, повторить с не-discoverable credential, проверить PIN и отмену кнопкой.
Expected: регистрация и вход работают; экран показывает RP ID; B/тайм-аут дают ошибку; PIN блокируется после 8 попыток.

- [ ] **Step 5: Завершить README**

Добавить точные команды сборки/прошивки, сопряжения, smoke-теста и ограничения (без secure element, только Windows/Android Chrome, без CTAP 2.1, flash encryption рекомендуется).

- [ ] **Step 6: Commit**

```bash
git add src/main.cpp README.md platformio.ini tools/ctap_probe.py
git commit -m "feat: wire full authenticator and document verification"
```
