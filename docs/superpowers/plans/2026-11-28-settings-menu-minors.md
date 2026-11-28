# Settings Menu Minor Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the four deferred minor findings from the settings-menu review: draw scroll markers, test 25-account scrolling, remove an unused member, and fix indentation.

**Architecture:** A pure helper in `ui::StatusFormat` derives marker text from the two flags the menu state machine already exposes; `M5Ui` only draws it in the footer strip. Everything else is test coverage and mechanical cleanup.

**Tech Stack:** PlatformIO, Arduino ESP32, M5Unified/M5GFX, native Unity tests.

**Spec:** `docs/superpowers/specs/2026-11-28-settings-menu-minors-design.md`

## Global Constraints

- BLE FIDO GATT only; CTAP2 `FIDO_2_0`; no bridge application.
- Keep the pinned footer strings verbatim: `A=Open B=Next C=Back` and `C hold=Power off`.
- Keep the account window at 4 rows and leave the `SettingsMenu` state machine unchanged.
- Never log PINs, PIN tokens, or private keys; keep firmware dumps out of Git.
- Commit locally on `main`; do not push (no remote is configured).
- Native tests: `$env:PATH = 'X:\bin;' + $env:PATH`; `$env:GCC_EXEC_PREFIX = 'X:\lib\gcc\'`; `python -m platformio test -e native`.
- Firmware builds: remove `GCC_EXEC_PREFIX`, then `python -m platformio run -e m5stack-stickc-plus2` and `python -m platformio run -e selftest`.

## Review Focus

- Portrait 135 px width: the `^`/`v` marks must fit beside `C hold=Power off` without covering it → helper test plus device acceptance.
- Single-page account lists: no markers when both flags are false → `test_scroll_markers_reflect_window_flags`.
- 25 accounts on a short screen: both scroll boundaries report the right window and flags → `test_settings_menu_accounts_25_window_boundaries`.
- Non-account screens: markers must not appear where `moreAbove/moreBelow` are false → existing `test_settings_menu_view_flags_in_all_states`.
- Repaint: changing markers must not leave stale glyphs; `runSettings()` already redraws on flag changes → device acceptance.

---

### Task 1: Scroll markers for the account list

**Files:**
- Modify: `src/ui/StatusFormat.h` (near `clipLineToWidth`)
- Modify: `src/ui/M5Ui.cpp:257` (`drawMenu`)
- Test: `tests/test_all.cpp`

**Interfaces:**
- Consumes: `settings::MenuView::moreAbove` / `moreBelow` (`bool`, already set in `Settings.cpp:308-309`).
- Produces: `ui::scrollMarkers(bool moreAbove, bool moreBelow) -> std::string`, returning `""`, `"^"`, `"v"`, or `"^v"` for the four flag combinations.

- [ ] **Step 1: Write the failing test**

Add `test_scroll_markers_reflect_window_flags` to `tests/test_all.cpp` and register it with `RUN_TEST`:

```cpp
TEST_ASSERT_EQUAL_STRING("", ui::scrollMarkers(false, false).c_str());
TEST_ASSERT_EQUAL_STRING("^", ui::scrollMarkers(true, false).c_str());
TEST_ASSERT_EQUAL_STRING("v", ui::scrollMarkers(false, true).c_str());
TEST_ASSERT_EQUAL_STRING("^v", ui::scrollMarkers(true, true).c_str());
```

- [ ] **Step 2: Run it to verify it fails**

Run the native test command from Global Constraints. Expected: compile error, `'scrollMarkers' is not a member of 'ui'`.

- [ ] **Step 3: Implement the helper**

In `src/ui/StatusFormat.h`, declare `inline std::string scrollMarkers(bool moreAbove, bool moreBelow)` next to `clipLineToWidth()` and return the four pinned strings above.

- [ ] **Step 4: Run the test to verify it passes**

Run the native suite. Expected: PASS, 105/105 tests (the previous baseline is 104).

- [ ] **Step 5: Draw the markers**

In `M5Ui::drawMenu()`, after `drawFooter(view.footer.c_str())`, set white-on-black text and print `ui::scrollMarkers(view.moreAbove, view.moreBelow).c_str()` at the coordinates returned by `ui::scrollMarkerPlacement(displayWidth, displayHeight, markers, measureTextWidth)` — the second footer row, with the right edge derived from the measured marker width. A fixed `x = width - 16` on the first row would overwrite the pinned hint on a 135 px portrait display. Do not alter `drawFooter()` or any footer string.

- [ ] **Step 6: Re-run the suite**

Run the native suite. Expected: PASS, 105/105.

- [ ] **Step 7: Commit**

```bash
git add src/ui/StatusFormat.h src/ui/M5Ui.cpp tests/test_all.cpp
git commit -m "feat: show account scroll markers in menu footer"
```

### Task 2: 25-account coverage and cleanup

**Files:**
- Modify: `tests/test_all.cpp`
- Modify: `src/ui/M5Ui.h:71-72,89-93`
- Modify: `src/ui/M5Ui.cpp:83`

**Interfaces:**
- Consumes: `settings::SettingsMenu::next()/previous()/view()` and `RecordingAccountManager` from the existing native tests.
- Produces: no new interface; `M5Ui::begin(SettingsStore&, CredentialAccountManager&)` keeps its signature.

- [ ] **Step 1: Write the 25-account test**

Add `test_settings_menu_accounts_25_window_boundaries` to `tests/test_all.cpp` next to `test_settings_menu_accounts_window_and_delete_one` and register it with `RUN_TEST`. Build 25 `AccountEntry` records with slots 0..24, open the Accounts screen, call `next()` 25 times (cursor 25 = `Delete all`), then assert `windowStart == 22`, `selected == 3`, `items.size() == 4`, `moreAbove == true`, `moreBelow == false`. Call `previous()` 25 times and assert `windowStart == 0`, `selected == 0`, `moreAbove == false`, `moreBelow == true`.

- [ ] **Step 2: Run the test**

Run the native suite. Expected: PASS, 106/106. If an assertion fails, fix `Settings.cpp` before continuing; the window logic must not need a special case for 25 records.

- [ ] **Step 3: Remove the unused member**

Delete `settings::CredentialAccountManager* accounts_` from `M5Ui.h` and its assignment in `M5Ui::begin()`. Keep `menu_.attach(settings, accounts)` as the only ownership path.

- [ ] **Step 4: Fix indentation**

In `M5Ui.h`, change the four-space indentation of `runSettings()`, `drawScreen()`, `settingsHoldBlocked_`, `settings_`, `menu_`, and `appliedOrientation_` to two spaces, matching the rest of the class.

- [ ] **Step 5: Run full verification**

Run the native suite (expected 106/106), then both firmware builds from Global Constraints (expected SUCCESS for `m5stack-stickc-plus2` and `selftest`).

- [ ] **Step 6: Commit**

```bash
git add tests/test_all.cpp src/ui/M5Ui.h src/ui/M5Ui.cpp
git commit -m "test: cover 25 accounts and tidy UI wiring"
```

## Final Acceptance

Flash `.pio/build/m5stack-stickc-plus2/firmware.bin` to `COM5` and ask the owner to confirm: the footer markers indicate content above/below the account window, neither appears on a single page, and both sit clear of the pinned footer text in portrait and landscape.
