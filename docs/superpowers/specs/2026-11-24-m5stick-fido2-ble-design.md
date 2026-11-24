# M5StickC Plus 2 как FIDO2-аутентификатор через BLE — дизайн

Дата: 2026-11-24

## Намерение и причина

Сделать прошивку для M5StickC Plus 2, которая работает как полноценный FIDO2/WebAuthn-аутентификатор (в роли passkey-ключа, как YubiKey), общающийся с хостом по Bluetooth Low Energy через **стандартный FIDO BLE GATT-транспорт**. Хост — Chrome/Edge на Windows и Chrome на Android без дополнительного мост-приложения. Пользователь подтверждает операцию физической кнопкой и видит запрашивающий сайт на экране.

## Цели

- Реализовать GATT-сервис FIDO (0xFFFD) с characteristics control point / status / length / revision и фрагментацией по спецификации FIDO BLE.
- Поддержать CTAP2-команды, достаточные для реального использования passkey: `authenticatorGetInfo`, `authenticatorMakeCredential`, `authenticatorGetAssertion`, `authenticatorGetNextAssertion`, `authenticatorClientPIN`, `authenticatorReset`, `authenticatorSelection` и `authenticatorCancel`.
- Поддержать как discoverable credentials (`rk`), так и обычные не-discoverable credentials, которые большинство сайтов создаёт по умолчанию.
- Поддержать несколько учётных записей для одного RP ID с перебором через `getNextAssertion`.
- Поддержать ES256 (`alg = -7`), user presence через кнопку и user verification через clientPIN (PIN/UV auth protocol 1).
- Хранить учётные данные в энергонезависимой памяти, шифруя приватные ключи.
- Показывать на экране RP ID / имя пользователя и требовать явного подтверждения (A/B) перед подписью.
- Собрать прошивку через PlatformIO и проверить её с реальным браузером.

## Не-цели

- U2F / CTAP1, FIDO по USB HID (у M5StickC Plus 2 USB — только UART/CH9102), PIV, OpenPGP, TOTP, BLE HID-клавиатура.
- Поддержка macOS/iOS в первой версии: браузеры этих платформ не используют стандартный FIDO BLE-транспорт; это потребовало бы отдельного моста.
- Аппаратная защита от физического вскрытия, secure element, attestation с сертификатом производителя.
- Биометрия и `userVerification` через отпечаток.
- CTAP 2.1-функции (`credentialManagement`, `config`, `largeBlobs`, `bioEnrollment`) в первой версии.

## Анти-цели (чего не делать)

- Не называть устройство «таким же безопасным, как YubiKey»: в нём нет secure element и защищённого аппаратного хранилища.
- Не логировать в серийный порт PIN, PIN-токены, приватные ключи или полные credential ID в production-сборке.
- Не подтверждать операцию автоматически без нажатия кнопки.
- Не отключать шифрование/бондинг BLE ради упрощения отладки в релизной конфигурации.
- Не заявлять `FIDO_2_1` в `getInfo`, если команды 2.1 не реализованы.

## Ограничения

- M5StickC Plus 2: ESP32-PICO-V3-02 (классический ESP32, dual core, 240 МГц), 8 МБ flash, 2 МБ PSRAM, BLE 4.2, экран ST7789V2 135×240, кнопки A (G37), B (G39), C (G35), HOLD (G4), buzzer (G2), RTC BM8563, IMU MPU6886, аккумулятор 200 мА·ч.
- Нет secure element; flash не зашифрована по умолчанию. Защита ключей — программная.
- Питание: устройство должно удерживать HOLD (G4) в высоком уровне после включения, иначе выключится.
- Arduino-ядро для ESP32 (PlatformIO `espressif32@6.7.0`) — совместимое с M5Unified и BLE Arduino library.

## Подходы

1. **Портировать проверенный Arduino-стек uru-card (выбран).** Проект uru-card (Apache-2.0) уже реализует FIDO2 BLE GATT, CTAP2 CBOR, clientPIN и хранилище на ESP32. Портирование на M5StickC Plus 2 сводится к замене дисплея/кнопок (M5Unified), адаптации хранилища и аудиту безопасности. Плюсы: минимальный риск ошибки в фрейминге и CBOR; минусы: код 2023 года, требует проверки и частичной переработки.
2. **ESP-IDF с нуля.** Больше контроля над безопасностью (PSA, flash encryption, eFuse), но существенно больше работы и выше риск несовместимости с Chrome.
3. **BLE HID / companion-приложение.** Даёт кроссплатформенность, но не является стандартным FIDO BLE-аутентификатором и требует второго компонента — отклонено по прямому выбору пользователя.

## Выбранная архитектура

### Стек и структура проекта

- PlatformIO, `framework = arduino`, платформа `espressif32@6.7.0`, board `m5stick-c`, `lib_deps`: M5Unified, BLE Arduino (входит в ядро), CBOR-библиотека (совместимая с uru-card YACL или аналог).
- Разделение на модули по образцу uru-card: `ble/` (GATT, advertising, security), `fido2/transport/ble/` (фрейминг), `fido2/ctap/` (парсинг/кодирование команд), `fido2/authenticator/` (логика), `fido2/crypto/`, `storage/`, `ui/`, `main.cpp`.
- Исходный код uru-card используется как reference implementation с соблюдением лицензии Apache-2.0 (сохранить NOTICE/атрибуцию).

### BLE GATT-транспорт

- Имя устройства: `M5Stick FIDO2`; appearance 0x00.
- Сервис `0xFFFD`; characteristics:
  - `F1D0FFF1-DEAA-ECEE-B42F-C9BA7ED623BB` — FIDO Control Point (write);
  - `F1D0FFF2-DEAA-ECEE-B42F-C9BA7ED623BB` — FIDO Status (notify, с CCDC 0x2902);
  - `F1D0FFF3-DEAA-ECEE-B42F-C9BA7ED623BB` — FIDO Control Point Length (read, big-endian);
  - `F1D0FFF4-DEAA-ECEE-B42F-C9BA7ED623BB` — FIDO Service Revision Bitfield (read/write), значение `0x20` (FIDO2 rev 1).
- Команды транспортного уровня: `PING`, `MSG`, `CANCEL`, `KEEPALIVE`; инициализирующий фрагмент с высоким битом и длиной big-endian, продолжения с seq 0..0x7f.
- Бондинг и шифрование соединения включаются до передачи CTAP-сообщений. Конкретный IO capability и метод сопряжения оставляется на усмотрение сборщика (дисплей + кнопки позволяют numeric comparison; fallback — just-works).
- После отключения — перезапуск advertising; во время подключения — иконка Bluetooth на экране.

### CTAP2

- `authenticatorGetInfo`: `versions = ["FIDO_2_0"]` в первой версии; AAGUID (16 байт, уникальный для проекта); options `rk`, `up`, `uv`, `clientPin`, `plat=false`, `pinUvAuthToken`; `maxMsgSize`, `pinUvAuthProtocols=[1]`, `maxCredentialCountInList`, `maxCredentialIdLength`, `transports=["ble"]`, `algorithms=[ES256]`. `FIDO_2_1` не объявляется, пока не реализованы команды 2.1.
- `makeCredential`: проверка `clientDataHash` и `rp`/`user`, генерация ключа на P-256, credential ID, packed self-attestation, уважение `rk` и `uv`/`pinUvAuth`, проверка `excludeList`.
  - Для `rk=false` (обычные credentials) генерируется **self-contained credential ID**: приватный ключ шифруется AES-GCM на device secret и упаковывается в ID. Устройство не хранит такую запись в NVS, но может проверить её целостность и использовать для `excludeList`.
  - Для `rk=true` создаётся запись в NVS с пользовательскими данными.
- `getAssertion`: поиск по `allowList` (self-contained ID расшифровывается) или по resident credentials, проверка RP ID, учёт `userVerification`, подтверждение кнопкой, счётчик signCount, возврат `authData` + подпись.
- `getNextAssertion` (0x08): перебор несколькихcredentials, найденных для RP ID; позволяет выбрать одну из нескольких учётных записей на сайте. Состояние перебора живёт до `CANCEL`/новой команды/тайм-аута.
- `clientPIN`: `getPINRetries`, `getKeyAgreement`, `setPIN`, `changePIN`, `getPINToken`; ECDH P-256 + AES-256-CBC + HMAC-SHA256 (protocol 1); PIN хранится в зашифрованном виде, попытки ограничены с блокировкой до `reset`.
- `reset`: только после физического подтверждения и в течение короткого тайм-аута после включения/подключения; очищает ключи и PIN.
- Ошибки CTAP2 кодируются стандартными кодами (`CTAP2_ERR_*`), включая `UV_BLOCKED`, `PIN_INVALID`, `USER_ACTION_TIMEOUT`, `CREDENTIAL_EXCLUDED`, `KEY_STORE_FULL`.

### Хранение и криптография

- Resident credentials и PIN-состояние хранятся в NVS; приватные ключи шифруются AES-GCM с ключом, выведенным из device secret, сгенерированного при первом запуске. Device secret хранится отдельно от зашифрованных данных.
- Не-discoverable credentials не занимают место в NVS: их ключ упакован в credential ID, зашифрован device secret.
- Ограниченное число resident credentials (например, 25), при исчерпании — `CTAP2_ERR_KEY_STORE_FULL` и понятное сообщение на экране.
- P-256 ECDH/ECDSA, SHA-256, AES, HMAC — через mbedTLS, входящий в Arduino ESP32.
- Рекомендуется (но не обязательно для первой версии) включить flash encryption; документировать, что без неё ключи уязвимы при физическом доступе.

### UX на устройстве

- Экраны: «Bluetooth ready», «Register <rpId>?», «Authenticate <rpId>», «Select account», «Confirm / Cancel», «PIN required», «Credential storage full», «Factory reset — hold A 5s».
- Кнопка A — подтвердить, B — отклонить, долгое нажатие C — выключение (с учётом HOLD).
- Во время ожидания подтверждения хост получает KEEPALIVE; тайм-аут действия — 30 с, затем `CTAP2_ERR_USER_ACTION_TIMEOUT`.
- Зуммер/LED для короткой обратной связи (опционально).

### Сборка и проверка

- `platformio.ini` с env `m5stack-stickc-plus2`, монитор 115200.
- На хосте: юнит-тесты CBOR/CTAP-парсинга (нативный target), если практично; основная проверка — интеграционная:
  1. Сопряжение в Windows/Android; проверка регистрации и аутентификации на `webauthn.me` / `webauthn.io`.
  2. Проверка `rk`, обычных credentials, `excludeList`, PIN-потока, нескольких аккаунтов на одном сайте и отмены кнопкой.
  3. Проверка keepalive и повторного подключения.
- Документация: `README.md` с инструкциями по сборке, прошивке, сопряжению и честным описанием ограничений безопасности.

## Решения, принятые при подготовке дизайна

1. **Обычные (не-discoverable) credentials — в scope.** Иначе большинство реальных сайтов не заработает. Решение: self-contained credential ID с AES-GCM-упакованным ключом; это влияет на формат ID и обработку `excludeList`.
2. **Несколько аккаунтов на один RP ID — в scope.** Добавлен `authenticatorGetNextAssertion` и экран выбора аккаунта; второй registration для того же RP не перезаписывает первый.
3. **Первая версия объявляет только `FIDO_2_0`.** Иначе браузер вызовет команды CTAP 2.1 (`credentialManagement`, `config`, `largeBlobs`) и получит `CTAP2_ERR_INVALID_CMD`. `FIDO_2_1` — отдельный этап.

## Что оставлено на усмотрение сборщика

- Точные версии/форки CBOR-библиотеки и способ vendoring кода uru-card.
- Метод сопряжения BLE (IO capability / numeric comparison vs just-works) и значение control point length с учётом MTU.
- Конкретный AAGUID и схема вывода device secret.
- Включение flash encryption и лимит resident credentials.
- Наличие и объём нативных юнит-тестов.

## Источники

- M5Stack StickC-Plus2 docs: https://docs.m5stack.com/en/core/M5StickC%20PLUS2
- uru-card (Arduino FIDO2 BLE authenticator, Apache-2.0): https://github.com/uru-card/uru-card
- ESP32Authenticator (свежий пример FIDO2/U2F + BLE): https://github.com/merlokk/ESP32Authenticator
