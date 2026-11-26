# M5StickC Plus 2 — FIDO2 BLE authenticator

Прошивка FIDO2/CTAP2 аутентификатора для M5StickC Plus 2 со стандартным
FIDO BLE GATT-транспортом. Хост — Chrome/Edge на Windows или Chrome на Android,
без вспомогательного приложения.

## Честное предупреждение

Это **не YubiKey**. У ESP32 нет сертифицированного аппаратного защищённого элемента:
приватные ключи хранятся в обычной flash-памяти микроконтроллера и могут быть
извлечены при физическом доступе к устройству. BLE-транспорт также не является
сертифицированным FIDO-транспортом. Используйте проект как учебный/экспериментальный,
а не как замену аппаратному ключу безопасности.

## Возможности

- GATT-сервис FIDO `0xFFFD` с характеристиками Control Point, Status, Control
  Point Length и Service Revision; фрагментация по спецификации FIDO BLE.
- CTAP2: `getInfo`, `makeCredential`, `getAssertion`, `getNextAssertion`,
  `clientPIN`, `reset`, `selection` (0x0B) и `cancel`, а также транспортный
  `PING`/`CANCEL` (KEEPALIVE подавлен — см. ограничения).
- ES256 (`alg = -7`), подтверждение физической кнопкой A, отмена кнопкой B,
  тайм-аут подтверждения 30 с с `CTAP2_ERR_USER_ACTION_TIMEOUT`.
- Discoverable (`rk=true`) и обычные не-discoverable credentials: ключ последних
  упакован в self-contained credential ID (AES-GCM), поэтому они не занимают NVS.
- Несколько учётных записей на один RP ID с перебором через `getNextAssertion`.
- PIN/UV auth protocol 1 (`getPINRetries`, `getKeyAgreement`, `setPIN`,
  `changePIN`, `getPINToken`), 8 попыток до блокировки.
- Учётные данные, PIN-состояние и device secret хранятся в NVS-пространстве
  `fido2` и переживают перезагрузку. При отказе NVS прошивка не запускает BLE
  (fail-closed), а не подменяет хранилище оперативной памятью.
- Экран показывает RP ID / имя пользователя; хост ждёт ответа до нажатия A/B
  (KEEPALIVE не отправляется — см. ограничения).

## Требования

- PlatformIO Core (CLI)
- Python 3
- Для native-тестов на Windows — MinGW-w64 (`gcc`/`g++` в `PATH`)
- Для smoke-теста: `python -m pip install bleak`
- Для проверки в браузере: Chrome/Edge на Windows или Chrome на Android

## Сборка и прошивка

Команды ниже используют `python -m platformio`, чтобы не зависеть от `pio` в `PATH`.
Если PlatformIO установил `pio` как команду, `pio run ...` — равнозначная замена.

```bash
python -m platformio run -e m5stack-stickc-plus2
python -m platformio run -e m5stack-stickc-plus2 -t upload
python -m platformio device monitor -b 115200
```

Прошивка использует `huge_app.csv`: при переходе со старой схемы разделов
необходимо стереть flash целиком, иначе таблица разделов не вступит в силу:

```bash
python -m platformio run -e m5stack-stickc-plus2 -t erase
```

## Тесты

Нативные тесты (62 теста, включая `test_dispatch_selection`) не требуют
железной платы. На Windows перед запуском добавьте MinGW-w64 в `PATH`:

```powershell
$env:PATH = "<path-to-mingw64>\bin;$env:PATH"   # например, D:\Tools\mingw64\bin
python -m platformio test -e native -v
```

Сборка обеих прошивочных конфигураций:

```bash
python -m platformio run -e m5stack-stickc-plus2
python -m platformio run -e selftest
```

## Self-test

```bash
python -m platformio run -e selftest -t upload
python -m platformio device monitor -b 115200
```

Self-test проверяет генерацию случайных байт, SHA-256, генерацию пары P-256,
ECDH на этой паре, подпись ECDSA 32-байтного хэша и шифрование/расшифрование
16 байт AES-GCM. В Serial выводится `SELFTEST OK` либо `SELFTEST FAIL: <step>`
(где `<step>` — имя не прошедшего шага); остальная логика приложения в этой
сборке не запускается.

Просмотр вывода требует физически подключённого устройства M5StickC Plus 2:
`python -m platformio device monitor` без устройства не даст лога.

## Сопряжение

1. Прошейте `m5stack-stickc-plus2`, подержите устройство включённым (GPIO 4
   удерживается HIGH в `setup()`, иначе питание отключится).
2. В Windows: **Settings → Bluetooth & devices → Add device → Bluetooth**,
   выберите **M5Stick FIDO2**. На Android: **Settings → Connected devices →
   Pair new device**. Сопряжение использует just-works (без числового сравнения),
   но BLE-соединение шифруется и бондинг сохраняется.
3. Убедитесь, что устройство сопряжено *до* первого WebAuthn-запроса: браузер
   требует защищённое (bonded) соединение для CTAP-команд.
4. Восстановление NVS при `ESP_ERR_NVS_NEW_VERSION_FOUND` (или
   `ESP_ERR_NVS_NO_FREE_PAGES`) вызывает `nvs_flash_erase()`: стирается **вся**
   partition NVS, а не только пространство `fido2`. Поэтому уничтожаются
   device secret FIDO, состояние PIN и все resident credentials — после такой
   процедуры устройство нужно зарегистрировать заново и повторить бондинг
   (BLE-ключи сопряжения тоже стираются).

## Проверка BLE вручную (nRF Connect)

1. Устройство рекламируется как **M5Stick FIDO2** с 16-битным сервисом `0xFFFD`.
   Канонический 128-битный UUID этого сервиса —
   `0000FFFD-0000-1000-8000-00805F9B34FB`; это **не** `F1D0FFF0-…`. Префикс
   `F1D0FFF*` относится только к характеристикам.
2. Характеристики: `F1D0FFF1-DEAA-ECEE-B42F-C9BA7ED623BB` (Control Point,
   write / write-no-response), `F1D0FFF2-…` (Status, notify, CCCD `0x2902`),
   `F1D0FFF3-…` (Control Point Length, read = `02 00` = 512), `F1D0FFF4-…`
   (Service Revision, read = `20`).
3. Подпишитесь на Status, запишите в Control Point кадр PING
   `81 03 00 61 62 63` (`0x81` = CMD_PING, длина 3, payload `abc`). В Status
   должен прийти тот же кадр — это проверяет полный цикл
   write → reassembly → notify → fragmentation.
4. CTAP2-ответы приходят кадрами `0x83`: полезная нагрузка — `status || CBOR`
   (`0x00` при успехе). Ошибки — `0xBF || status`.

## Smoke-тест без браузера

```bash
python -m pip install bleak
python tools/ctap_probe.py
python tools/ctap_probe.py "M5Stick FIDO2"   # или адрес BLE
```

Скрипт подключается по BLE, читает Length (`F1D0FFF3`) и Revision (`F1D0FFF4`),
отправляет initiating-кадр `83 00 03 A1 01 04` (CTAP `getInfo`), собирает
фрагменты ответа и печатает hex. Ожидаемые значения: Length `02 00`, Revision
`20`, cmd `0x83`, status `0x00`, а в CBOR — `FIDO_2_0`, `ble` и `alg -7`.
Выходной код 0 означает, что все проверки пройдены.

В текущем окружении физического устройства нет: выполнялись только сборки,
нативные тесты и `python -m py_compile tools/ctap_probe.py`. Smoke-тест на
реальном BLE-устройстве и сценарии в браузере должны быть выполнены отдельно.

## Ручной чек-лист WebAuthn (на реальном устройстве)

1. Откройте `webauthn.me` (или `webauthn.io`) в Chrome на Windows/Android.
2. Зарегистрируйте passkey с `rk=true` (discoverable credential), подтвердите
   на экране кнопкой A. Проверьте, что показан RP ID, а запись появилась в NVS.
3. Аутентифицируйтесь на том же сайте: экран показывает RP ID, кнопка A
   подтверждает, B отклоняет, а по истечении 30 с приходит тайм-аут.
4. Повторите регистрацию/аутентификацию с обычной (не-discoverable)
   credential (`rk=false`): запись в NVS не создаётся, вход работает после
   перезагрузки устройства.
5. Зарегистрируйте две учётные записи для одного RP ID и проверьте перебор
   через `getNextAssertion` / экран выбора аккаунта.
6. Установите PIN через `clientPIN`, проверьте `changePIN`, верный и неверный
   PIN; после 8 неудачных попыток PIN блокируется до factory reset.
7. Проверьте отмену: кнопка B и транспортный `CANCEL` (0xBE) прерывают операцию;
   хост получает KEEPALIVE `PROCESSING` / `UPNEEDED`.
8. Проверьте повторное подключение: после отключения advertising
   перезапускается, PING и WebAuthn работают снова.
9. **Эти пункты не выполнялись в среде разработки** — для них нужно реальное
   устройство и браузер.

## Структура проекта

- `src/ble/` — GATT-транспорт, реклама, сопряжение, фрейминг.
- `src/cbor/`, `src/ctap/` — кодек CBOR и парсер/диспетчер CTAP2.
- `src/crypto/`, `src/storage/` — mbedTLS-криптография, NVS-бэкенд, хранилище учётных данных.
- `src/fido2/` — логика аутентификатора (makeCredential/getAssertion/clientPIN/reset/selection).
- `src/ui/` — M5Unified UI и hardware-independent интерфейс `Ui`.
- `tests/` — нативные тесты (Unity) и фейки; `tools/ctap_probe.py` — BLE smoke-тест.
- `platformio.ini` — окружения `native`, `m5stack-stickc-plus2`, `selftest`.

## Ограничения

- **Нет secure element**: приватные ключи лежат в flash (зашифрованы программно
  device secret). Для production рекомендуется включить flash encryption и
  secure boot; в этой прошивке они не включаются.
- Объявляется только `FIDO_2_0`. CTAP 2.1 не поддерживается: нет
  `credentialManagement`, `config`, `largeBlobs`, `bioEnrollment`.
- `getInfo` объявляет `uv=false`: Windows не открывает свой PIN/UV-диалог и
  работает в режиме подтверждения кнопкой (`up`). Команды `clientPIN`
  реализованы, но Windows их не вызывает; PIN можно задать только другим
  CTAP-клиентом.
- `clientPIN` не реализует субкоманду 0x09
  (`getPinUvAuthTokenUsingPinWithPermissions`, CTAP 2.1): поддерживается только
  CTAP 2.0 `getPINToken` (0x05). Нет отдельного экрана согласия для
  `getPINToken` и кода `PIN_AUTH_BLOCKED` (блокировка возвращается как
  `PIN_BLOCKED`).
- KEEPALIVE-уведомления (`0x82 || status`) подавлены: Windows отвергает такой
  двухбайтовый кадр как первый кадр ответа (`FirstPacket`, `0x8007000D`), из-за
  чего подтверждение кнопкой никогда не наступало. Клиент ожидает ответ до
  30-секундного тайм-аута прошивки.
- Обычные (не-resident) credentials находятся только по `allowCredentials`.
  Сайты, которые делают `getAssertion` без списка (например, webauthn.me
  «Authenticate»), требуют зарегистрировать credential с `rk=true`.
- Поддерживаются только Chrome/Edge на Windows и Chrome на Android.
  macOS/iOS не поддерживаются: браузеры этих платформ не используют стандартный
  FIDO BLE-транспорт.
- Вне scope: U2F/CTAP1, FIDO по USB HID, PIV, OpenPGP, TOTP, BLE HID-клавиатура,
  биометрия и аппаратная attestation с сертификатом производителя.
- В серийный порт не логируются PIN, PIN-токены и приватные ключи.
