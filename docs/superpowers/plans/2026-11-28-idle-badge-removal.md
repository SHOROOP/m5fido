# Удаление дублирующей надписи Bluetooth ready — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Убрать из idle-экрана надпись `Bluetooth ready`, дублирующую верхний бар, сохранив подсказку ожидания клиента.

**Architecture:** В hardware-независимый `StatusFormat.h` добавляется хелпер содержимого idle; `M5Ui` использует его и в `begin()`, и в `showIdle()`, а ветка `Screen::Idle` перестаёт печатать `badge_`. Нативный тест фиксирует содержимое idle, пиксельная проверка — на устройстве.

**Tech Stack:** PlatformIO, Arduino ESP32, M5Unified, Unity native tests.

**Spec:** `docs/superpowers/specs/2026-11-28-idle-badge-removal-design.md`

## Global Constraints

- Не менять CTAP/BLE/кнопки/тайм-аут/KEEPALIVE.
- Не добавлять новые состояния экрана, строки и настройки.
- Верхний бар и его частичная перерисовка остаются без изменений.
- Коммиты только локально в `main`, без push.

## Review Focus

- Idle после подключения хоста: бар показывает `connected`, но в центре не должно быть `Bluetooth ready` → тест `test_idle_body_has_no_ble_status_duplicate` и визуальная проверка после прошивки.
- Idle не должен стать пустым: остаётся ровно одна строка `Waiting for a client...` → тот же тест с literal-ожиданием.
- `begin()` и `showIdle()` должны давать одинаковый idle → оба вызывают один хелпер; проверить по коду и на устройстве после отмены операции.
- Prompt/status/select обязаны сохранить свои заголовки → визуальная проверка на устройстве, код `drawScreen()` для не-idle не трогается.
- Частичная перерисовка бара не должна вернуть старую надпись → визуальная проверка с изменением заряда/состояния BLE.

---

### Task 1: Hardware-independent idle content

**Files:**
- Modify: `src/ui/StatusFormat.h`
- Test: `tests/test_all.cpp`

**Interfaces:**
- Consumes: nothing.
- Produces: `std::vector<std::string> ui::idleBodyLines()` — ровно одна строка `Waiting for a client...`.

- [ ] **Step 1: Write the failing test**

Add to `tests/test_all.cpp` near the other `statusformat` tests:

```cpp
void test_idle_body_has_no_ble_status_duplicate(void) {
  const std::vector<std::string> lines = ui::idleBodyLines();
  TEST_ASSERT_EQUAL_size_t(1, lines.size());
  TEST_ASSERT_EQUAL_STRING("Waiting for a client...", lines[0].c_str());
}
```

Register it with `RUN_TEST(test_idle_body_has_no_ble_status_duplicate);` in `main()`.

- [ ] **Step 2: Run test to verify it fails**

Run the native suite with the documented MinGW `PATH`/`GCC_EXEC_PREFIX` setup.
Expected: compile error — `idleBodyLines` is not a member of `ui`.

- [ ] **Step 3: Implement the helper in `src/ui/StatusFormat.h`**

Declare and define `inline std::vector<std::string> idleBodyLines()` returning
`{"Waiting for a client..."}`. No BLE state, battery level or constants.

- [ ] **Step 4: Run test to verify it passes**

Run the native suite. Expected: all test cases pass.

- [ ] **Step 5: Commit**

```bash
git add src/ui/StatusFormat.h tests/test_all.cpp
git commit -m "test: pin idle body without BLE duplicate"
```

### Task 2: Use the helper in the firmware and update docs

**Files:**
- Modify: `src/ui/M5Ui.cpp`
- Modify: `docs/mockups/ui-layout-v1.html`
- Modify: `docs/superpowers/plans/2026-11-28-ui-status-bar.md`

**Interfaces:**
- Consumes: `ui::idleBodyLines()` from Task 1.
- Produces: no new interfaces.

- [ ] **Step 1: Remove the idle badge from firmware**

In `M5Ui::begin()` and `M5Ui::showIdle()`, replace the idle body assignment with
`lines_ = ui::idleBodyLines();` and stop assigning `badge_` for idle. In
`M5Ui::drawScreen()`, remove the `drawWrapped(badge_, 4)` call from the
`Screen::Idle` branch; keep `M5.Display.println();`, the single body line and
the `C hold=Power off` hint.

- [ ] **Step 2: Update the recorded UI artefacts**

Remove the `Bluetooth ready` title from the idle mockup and replace the two
plan lines that explicitly assign `badge_ = "Bluetooth ready"` with the helper
call. Leave all prompt/status/select text unchanged.

- [ ] **Step 3: Verify builds**

Run `python -m platformio test -e native`, `python -m platformio run -e m5stack-stickc-plus2`
and `python -m platformio run -e selftest`. Expected: native 87/87, both builds SUCCESS.

- [ ] **Step 4: Flash and visually accept**

Flash `.pio/build/m5stack-stickc-plus2/firmware.bin` to `COM5`. Ask the device
owner to confirm: idle shows only the bar + `Waiting for a client...`, and
prompt/status/account screens still show their headings.

- [ ] **Step 5: Commit**

```bash
git add src/ui/M5Ui.cpp docs/mockups/ui-layout-v1.html docs/superpowers/plans/2026-11-28-ui-status-bar.md
git commit -m "fix: drop redundant Bluetooth ready line from idle"
```
