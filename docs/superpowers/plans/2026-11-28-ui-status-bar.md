# UI Status Bar Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Всегда видимый верхний бар с BLE-иконкой и процентом заряда плюс карточки запросов регистрации/аутентификации на M5StickC Plus 2.

**Architecture:** Общая функция отрисовки бара `M5Ui::drawChrome()` вызывается перед любым экраном; `M5Ui` хранит текущее состояние экрана и перерисовывает его целиком при смене данных. Значения батареи и BLE-соединения приходят из `M5.Power.getBatteryLevel()` и нового `FidoBle::connected()`; форматирование вынесено в Arduino-независимый заголовок и покрыто нативными тестами. CTAP, кнопки и KEEPALIVE не меняются.

**Tech Stack:** PlatformIO, Arduino ESP32 2.0.16 (`espressif32@6.7.0`), M5Unified 0.3.0, Arduino BLE, Unity native tests, C++17.

**Spec:** `docs/superpowers/specs/2026-11-28-ui-status-bar-design.md` (и макет `docs/mockups/ui-layout-v1.html`, вариант Б).

## Global Constraints

- Экран логически 240×135, но M5Unified может вернуть повёрнутые оси — все размеры брать из `M5.Display.width()` / `height()`.
- Бар присутствует на всех экранах: idle, registration, authentication, select account, status.
- Источники данных ровно те: `M5.Power.getBatteryLevel()` и `FidoBle::connected()` (`getConnectedCount() > 0`). Нет заглушек, нет BLE-сканирования, нет новых зависимостей.
- `-1` и любое значение вне `[0, 100]` → текст `--`; заряд `<= 30` → красный индикатор. Подписи состояний BLE ровно `advertising` и `connected`.
- Не изменять CTAP-логику, раскладку кнопок (A — подтверждение, B — вперёд/отказ, C — назад, C hold — питание), 30-секундный тайм-аут и KEEPALIVE.
- Не логировать PIN, PIN-токены, приватные ключи и произвольный текст статуса в Serial.
- Arduino/BLE-зависимости только в `.cpp`; `src/ui/Ui.h`, `src/ui/M5Ui.h`, `src/ui/StatusFormat.h` и `tests` остаются пригодными для native-сборки.
- Коммиты только локальные в `main`, без push.
- Native-тесты в Windows: сначала `subst X: C:\mingw64`, затем в PowerShell `$env:PATH = 'X:\bin;' + $env:PATH; $env:GCC_EXEC_PREFIX = 'X:\lib\gcc\'; python -m platformio test -e native`. Сборки прошивки запускать без этих переменных окружения.

## Review Focus

- **Повёрнутый экран 135×240:** бар не должен уходить за край, карточка не должна перекрывать подписи кнопок → приёмка на устройстве в Task 4 (проверить все состояния после прошивки).
- **Батарея `-1` / `101` / ровно `30` и `31`:** неверный порог или формат → Task 1, тесты `test_statusformat_battery_*`.
- **BLE ещё не запущен (`server == nullptr`) либо хост отключился:** иконка должна показывать `advertising`, а не `connected` → Task 2 (`connected()` возвращает false, пока `begin()` не создал сервер) и Task 4 (idle до подключения, `connected` после).
- **Блокирующий диалог/выбор аккаунта:** бар должен обновляться и оставаться видимым, когда `confirm()` / `selectAccount()` не возвращаются в `loop()` → Task 3 обновляет бар по таймеру внутри обоих циклов; Task 4 проверяет смену BLE-состояния на запросе.
- **Длинный RP ID / имя пользователя / текст статуса:** перенос строк не должен затирать бар и нижние подписи → Task 3 (`drawWrapped` с шириной карточки) и Task 4 с длинным RP ID.
- **Ненамеренное логирование статуса в Serial:** статус остаётся на экране, но не попадает в лог → проверка кода в Task 3 (в `showStatus()` не добавлять `Serial.println(text)`).

---

### Task 1: Arduino-независимые хелперы статуса

**Files:**
- Create: `src/ui/StatusFormat.h`
- Modify: `tests/test_all.cpp` (добавить include и 3 теста рядом с тестами UI)
- Modify/commit: `docs/superpowers/specs/2026-11-28-ui-status-bar-design.md`, `docs/mockups/ui-layout-v1.html` (артефакты одобренного дизайна)

**Interfaces:**
- Consumes: нет.
- Produces:
  - `std::string ui::formatBatteryPercent(int level)` — `"0%"`…`"100%"` либо `"--"`;
  - `bool ui::batteryLevelIsLow(int level)` — true только для `0 <= level <= 30`;
  - `const char* ui::bleStateLabel(bool connected)` — `"connected"` либо `"advertising"`.
  Все три — `inline` в заголовке, без Arduino include.

- [x] **Step 1: Добавить падающие тесты**

Добавить `#include "../src/ui/StatusFormat.h"` и тесты в `tests/test_all.cpp`:

```cpp
void test_statusformat_battery_percent(void) {
  TEST_ASSERT_EQUAL_STRING("--", ui::formatBatteryPercent(-1).c_str());
  TEST_ASSERT_EQUAL_STRING("0%", ui::formatBatteryPercent(0).c_str());
  TEST_ASSERT_EQUAL_STRING("30%", ui::formatBatteryPercent(30).c_str());
  TEST_ASSERT_EQUAL_STRING("87%", ui::formatBatteryPercent(87).c_str());
  TEST_ASSERT_EQUAL_STRING("100%", ui::formatBatteryPercent(100).c_str());
  TEST_ASSERT_EQUAL_STRING("--", ui::formatBatteryPercent(101).c_str());
}

void test_statusformat_low_battery_threshold(void) {
  TEST_ASSERT_FALSE(ui::batteryLevelIsLow(-1));
  TEST_ASSERT_TRUE(ui::batteryLevelIsLow(0));
  TEST_ASSERT_TRUE(ui::batteryLevelIsLow(30));
  TEST_ASSERT_FALSE(ui::batteryLevelIsLow(31));
  TEST_ASSERT_FALSE(ui::batteryLevelIsLow(100));
}

void test_statusformat_ble_state_labels(void) {
  TEST_ASSERT_EQUAL_STRING("advertising", ui::bleStateLabel(false));
  TEST_ASSERT_EQUAL_STRING("connected", ui::bleStateLabel(true));
}
```

Зарегистрировать их вызовами `RUN_TEST(...)` рядом с существующими UI-тестами в `main()`.

- [x] **Step 2: Прогнать тесты и увидеть RED**

Run: `subst X: C:\mingw64`, затем `$env:PATH = 'X:\bin;' + $env:PATH; $env:GCC_EXEC_PREFIX = 'X:\lib\gcc\'; python -m platformio test -e native`
Expected: компиляция падает с `fatal error: src/ui/StatusFormat.h: No such file or directory`.

- [x] **Step 3: Реализовать хелперы**

Создать `src/ui/StatusFormat.h` с тремя `inline`-функциями точных сигнатур из Interfaces. `formatBatteryPercent` использует `std::to_string(level) + "%"` только для допустимого диапазона; `batteryLevelIsLow` — целочисленное сравнение без приведений плавающих точек; `bleStateLabel` возвращает строковый литерал.

- [x] **Step 4: Прогнать тесты и увидеть GREEN**

Run: та же команда native-тестов.
Expected: все тесты проходят, включая 3 новых (например `77 test cases: 77 succeeded`).

- [x] **Step 5: Коммит**

```bash
git add src/ui/StatusFormat.h tests/test_all.cpp docs/superpowers/specs/2026-11-28-ui-status-bar-design.md docs/mockups/ui-layout-v1.html
git commit -m "feat: add status bar formatting helpers with tests"
```

---

### Task 2: BLE-состояние для UI

**Files:**
- Modify: `src/ble/FidoBle.h` (объявление)
- Modify: `src/ble/FidoBle.cpp` (определение рядом с `FidoBle::begin()`)

**Interfaces:**
- Consumes: `FidoBle::Impl::server` (`BLEServer*`, инициализируется `nullptr` в конструкторе и `BLEDevice::createServer()` в `begin()`).
- Produces: `bool fido_ble::FidoBle::connected() const` — true только когда сервер создан и `server->getConnectedCount() > 0`.

- [x] **Step 1: Добавить объявление**

В `src/ble/FidoBle.h` в public-секцию после `sendKeepalive(uint8_t status)` добавить комментарий «Только для статус-бара UI: нет хост-соединения до begin()» и `bool connected() const;`. Не менять остальной публичный API.

- [x] **Step 2: Реализовать**

В `src/ble/FidoBle.cpp` определить `bool FidoBle::connected() const` как проверку `impl_->server != nullptr && impl_->server->getConnectedCount() > 0`. Не трогать BLE-колбэки и не добавлять логирование.

- [x] **Step 3: Проверить сборку**

Run (без переменных окружения native): `python -m platformio run -e m5stack-stickc-plus2`
Expected: `SUCCESS`. Затем `python -m platformio run -e selftest` — `SUCCESS`.

- [x] **Step 4: Коммит**

```bash
git add src/ble/FidoBle.h src/ble/FidoBle.cpp
git commit -m "feat: expose BLE connection state to status UI"
```

---

### Task 3: Бар и карточки в M5Ui

**Files:**
- Modify: `src/ui/M5Ui.h`
- Modify: `src/ui/M5Ui.cpp`
- Modify: `README.md` (одна строка про бар в разделе «Возможности»)

**Interfaces:**
- Consumes: `ui::formatBatteryPercent`, `ui::batteryLevelIsLow`, `ui::bleStateLabel` (Task 1); `fido_ble::activeInstance()->connected()` (Task 2).
- Produces (все private, кроме `begin`/`ready`/ existing `Ui` overrides):
  - `enum class Screen { Idle, Prompt, Status };`
  - `void drawChrome();` — бар высоты `kBarHeight = 18`: BLE-глиф + `bleStateLabel`, контур батареи с заполнением и текст `formatBatteryPercent`; цвет заполнения из `batteryLevelIsLow`.
  - `void drawCard(const char* badge, const std::vector<std::string>& lines, const char* footer);` — рамка под баром, заголовок, строки тела, две нижние подписи.
  - `void drawScreen();` — `drawChrome()`, затем либо обычный текст idle, либо `drawCard` для `Screen::Prompt` и `Screen::Status`.
  - `void syncChrome();` — прочитать `M5.Power.getBatteryLevel()` и `connected()` (при `activeInstance() == nullptr` считать false) в кэш `batteryLevel_`, `bleConnected_`.
  - `void redraw();` — `syncChrome()` + `drawScreen()`.
  - `void refreshChrome();` — прочитать значения в временные переменные, и только если они отличаются от кэша, обновить кэш и вызвать `drawScreen()`.
  - Поля: `Screen screen_`, `std::string badge_`, `std::vector<std::string> lines_`, `std::string footer_`, `int batteryLevel_`, `bool bleConnected_`. Удалить неиспользуемый `status_`.

- [x] **Step 1: Подготовить состояние экрана в заголовке**

В `src/ui/M5Ui.h` добавить `enum class Screen`, перечисленные private-методы и поля, удалить `status_`. Сигнатуры публичных методов `Ui` и button map в комментарии не менять. В `drawWrapped()` оставить сигнатуру, но в реализации ограничить ширину `M5.Display.width() - 14`, чтобы текст не выходил за рамку карточки.

- [x] **Step 2: Реализовать общую отрисовку**

В `src/ui/M5Ui.cpp`:
- заменить текущие `drawPrompt()`, `drawStatus()`, `drawIdle()` на `drawChrome()`, `drawCard()`, `drawScreen()`, `syncChrome()`, `redraw()`, `refreshChrome()` с сигнатурами из Interfaces;
- `drawChrome()` рисует разделитель на `y = kBarHeight`, BLE-глиф (небольшой пиксельный знак в левой части), подпись `ui::bleStateLabel(bleConnected_)`, контур батареи шириной ~14 px с заполнением по `batteryLevel_` и текст `ui::formatBatteryPercent(batteryLevel_)` справа; для заряда <= 30% заполнение красное;
- `drawCard()` использует `M5.Display.drawRect()` с отступами 3 px, тело печатает через `drawWrapped()`, подписи `A=Confirm  B=Reject` / `C hold=Power off` выводятся у нижнего края и не перекрываются рамкой;
- `M5Ui::begin()` после проверки размеров выставляет `Screen::Idle`, `badge_ = "Bluetooth ready"`, `lines_ = {"Waiting for a client..."}`, `footer_ = "C hold=Power off"`, вызывает `redraw()`, затем `ready_ = true`.

- [x] **Step 3: Перевести все экраны на общую отрисовку**

В `src/ui/M5Ui.cpp`:
- `showIdle()` (если `ready_`) выставляет те же поля, что `begin()`, и вызывает `redraw()`;
- `showStatus(text)` выставляет `Screen::Status`, `badge_ = "Status"`, `lines_ = {text}`, `footer_ = "C hold=Power off"` и вызывает `redraw()`; по-прежнему не писать текст статуса в Serial;
- `confirm()` выставляет `Screen::Prompt`, `badge_ = title` («Register» или «Authenticate»), `lines_ = {rpId, "User: " + user}`, `footer_ = "A=Confirm  B=Reject"`, вызывает `redraw()` до первого `sendUpNeeded()`;
- `selectAccount()` выставляет `Screen::Prompt`, `badge_ = "Select account i/n"`, `lines_ = {names[index]}`, `footer_` с ранее использовавшимся форматом `A=OK B=Next C=Prev Ns` и вызывает `redraw()` при каждом изменении секунды или индекса вместо текущего `drawPrompt()`.

- [x] **Step 4: Обновлять бар внутри блокирующих циклов**

В `confirm()` и `selectAccount()` вызывать `refreshChrome()` внутри уже существующей ветки `now - lastKeepalive >= kKeepaliveIntervalMs` (100 мс), рядом с `sendUpNeeded()`. Отдельного таймера не заводить: `refreshChrome()` перерисовывает экран только при изменении видимых значений, поэтому опрос каждые 100 мс не вызывает мерцания. Не трогать порядок проверки кнопок, `powerOffRequested()` и `UI_TIMEOUT_MS`.

- [x] **Step 5: Документация**

Добавить в `README.md` в список «Возможности» строку: верхний бар показывает состояние BLE и заряд батареи и остаётся видимым на всех экранах, включая запросы.

- [x] **Step 6: Верификация и коммит**

Run (в чистой сессии PowerShell, без GCC_EXEC_PREFIX): `python -m platformio run -e m5stack-stickc-plus2`, затем `python -m platformio run -e selftest`.
Expected: обе сборки `SUCCESS`.
Run (с переменными native из Global Constraints): `python -m platformio test -e native`
Expected: все тесты проходят, включая 3 новых хелперных.

```bash
git add README.md src/ui/M5Ui.h src/ui/M5Ui.cpp
git commit -m "feat: show persistent BLE and battery status bar"
```

---

### Task 4: Приёмка на устройстве

**Files:** нет (только прошивка и проверка).

**Interfaces:**
- Consumes: прошивка из Task 3; `COM5`; команда из истории проекта:

```powershell
python "C:\.platformio\packages\tool-esptoolpy\esptool.py" --port COM5 --baud 921600 write_flash --flash_size 4MB 0x10000 "D:\Work\m5stick-fido\.pio\build\m5stack-stickc-plus2\firmware.bin"
```

- Produces: подтверждение, что все состояния экрана соответствуют макету Б и бар не исчезает.

- [x] **Step 1: Прошить**

Run: команда выше.
Expected: `Hash of data verified` и `Hard resetting via RTS pin`.

- [x] **Step 2: Проверить состояния**

Попросить пользователя посмотреть на устройстве:
1. idle до подключения: `advertising`, батарея с `%` или `--`;
2. во время запроса регистрации и аутентификации (включая длинный RP ID) бар остаётся на месте, карточка не перекрывает подписи кнопок;
3. выбор аккаунта (нужны две учётные записи на один RP) — бар и счётчик секунд видны;
4. после подключения хостом подпись меняется на `connected`, включая открытый диалог подтверждения;
5. после подтверждения/отказа экран возвращается в idle с баром.

- [x] **Step 3: Зафиксировать результат**

Если найдено расхождение с макетом, записать конкретный экран и симптом, вернуться к Task 3 новой итерацией с тестом/проверкой. Если всё корректно — задача завершена, коммит не требуется.

## Self-Review Checklist (для исполнителя)

- [x] Все экраны из дизайна перечислены в Task 3 и проверены в Task 4.
- [x] Порог 30%, `-1`, `101`, подписи BLE проверены в Task 1.
- [x] `connected()` не обращается к нулевому серверу (Task 2).
- [x] Бар обновляется в обоих блокирующих циклах; KEEPALIVE и кнопочная логика не изменены.
- [x] Ни один новый лог не содержит текст статуса, PIN или ключи.
- [x] Коммиты локальные, без push.
