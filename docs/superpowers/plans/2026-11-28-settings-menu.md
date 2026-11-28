# Settings Menu Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Добавить на M5StickC Plus 2 меню настроек: долгое нажатие A в idle открывает выбор ориентации и управление сохранёнными аккаунтами с удалением одного или всех, не затрагивая PIN и CTAP.

**Architecture:** Hardware-independent `settings` слой хранит ориентацию через существующий `StorageBackend`, моделирует переходы меню и скрывает операции над аккаунтами за интерфейсом `AccountManager`. `CredentialStore` получает три операции над записями; адаптер связывает их с моделью. `M5Ui` только рисует `MenuView` и передаёт нажатия, а `main.cpp` подключает зависимости и опрашивает меню в `loop()`.

**Tech Stack:** PlatformIO, Arduino ESP32, M5Unified, espressif32 6.7.0, Unity native tests.

**Spec:** `docs/superpowers/specs/2026-11-28-settings-menu-design.md`, макет `docs/mockups/settings-menu-v2.html`

## Global Constraints

- Не менять CTAP-команды, кнопки подтверждения, 30-секундный тайм-аут, KEEPALIVE, BLE GATT и `C hold`.
- Не вызывать `factoryReset()` из меню; PIN и device secret должны пережить удаление всех аккаунтов.
- Не логировать PIN, PIN-токены, приватные ключи и их производные.
- Верхний бар BLE/батареи виден на всех экранах, включая меню.
- Меню открывается только долгим нажатием A (1000 мс) на idle-экране; подсказка внизу экрана.
- Ориентации: `Portrait`=0, `LandscapeA`=1, `LandscapeB`=3; значение по умолчанию `LandscapeA`.
- Ключ NVS для ориентации — `uirot`, один байт.
- Уведомления `Saved`, `Not saved`, `Deleted`, `Delete failed` живут 1500 мс.
- Окно списка аккаунтов — 4 строки, включая последний пункт `Delete all`.
- Коммиты только локально в `main`, без push.

## Review Focus

- A hold во время запроса CTAP не должен открывать меню → `M5Ui::poll()` проверяет `screen_ == Idle`; проверка на устройстве в Task 4.
- Хост может прислать `getInfo`, пока меню открыто → меню не закрывается, `FidoBle::loop()` продолжает опрашиваться; проверка на устройстве в Task 4.
- После `Delete all` PIN рабочий и регистрация проходит → `test_credentialstore_erase_all_preserves_pin_and_secret` в Task 2 и приёмка в Task 4.
- Битая запись в NVS не блокирует список → `test_credentialstore_list_skips_corrupt_record` в Task 2.
- Все 25 аккаунтов достижимы на коротком экране → `test_settings_menu_accounts_window_and_delete_one` в Task 3.
- Подсказка жеста видна внизу idle → `test_idle_footer_has_settings_hint` в Task 4.
- Выбор ориентации переживает перезагрузку → `test_settings_store_roundtrip_and_invalid_values` в Task 1 и приёмка в Task 4.

---

### Task 1: Hardware-independent settings and orientation storage

**Files:**
- Create: `src/settings/Settings.h`
- Create: `src/settings/Settings.cpp`
- Test: `tests/test_all.cpp`

**Interfaces:**
- Consumes: `storage::StorageBackend` (`read`, `write`), `storage::MemoryStorageBackend` in tests.
- Produces:
  - `settings::Orientation { Portrait, LandscapeA, LandscapeB }`, `settings::kDefaultOrientation`, `constexpr uint8_t settings::rotationFor(Orientation)`.
  - `struct settings::AccountEntry { uint32_t slot; std::string rpId; std::string userName; std::string displayName; }`.
  - `class settings::AccountManager` with `virtual bool list(std::vector<AccountEntry>& out) = 0`, `virtual bool erase(uint32_t slot) = 0`, `virtual bool eraseAll() = 0`.
  - `struct settings::MenuView { std::string title; std::vector<std::string> items; size_t selected; size_t windowStart; bool moreAbove; bool moreBelow; settings::Orientation orientation; std::string footer; std::string notice; }`.
  - `class settings::SettingsStore` with `explicit SettingsStore(storage::StorageBackend& backend)`, `void enable(bool value)`, `bool enabled() const`, `Orientation load()`, `bool save(Orientation value)`.
  - `class settings::SettingsMenu` declaration with the interface from Task 3; implementations of `SettingsMenu` come in Task 3.

- [ ] **Step 1: Write failing tests**

Add to `tests/test_all.cpp` next to the statusformat tests:

```cpp
void test_settings_orientation_rotation_mapping(void) {
  TEST_ASSERT_EQUAL_UINT8(0,
                          settings::rotationFor(settings::Orientation::Portrait));
  TEST_ASSERT_EQUAL_UINT8(
      1, settings::rotationFor(settings::Orientation::LandscapeA));
  TEST_ASSERT_EQUAL_UINT8(
      3, settings::rotationFor(settings::Orientation::LandscapeB));
}

void test_settings_store_roundtrip_and_invalid_values(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore store(backend);
  TEST_ASSERT_TRUE(store.load() == settings::kDefaultOrientation);
  TEST_ASSERT_FALSE(store.enabled());

  store.enable(true);
  TEST_ASSERT_TRUE(store.load() == settings::Orientation::LandscapeA);
  TEST_ASSERT_TRUE(store.save(settings::Orientation::LandscapeB));
  TEST_ASSERT_TRUE(store.load() == settings::Orientation::LandscapeB);

  const util::Bytes corrupt{0x09};
  TEST_ASSERT_TRUE(backend.write("uirot", spanOf(corrupt)));
  TEST_ASSERT_TRUE(store.load() == settings::Orientation::LandscapeA);
}
```

Register both with `RUN_TEST(...)` in `main()`.

- [ ] **Step 2: Run tests to verify they fail**

With `X:` mapped to `C:\mingw64`, set `PATH` to `X:\bin` first and `GCC_EXEC_PREFIX` to `X:\lib\gcc\`, then run `python -m platformio test -e native`. Expected: compile error, `settings` namespace missing.

- [ ] **Step 3: Implement the primitives**

In `src/settings/Settings.h` declare the exact types above; define `rotationFor` inline as `0/1/3`. In `src/settings/Settings.cpp` implement `SettingsStore`: `enable()` sets a bool (default false); `load()` returns `kDefaultOrientation` when disabled, when `uirot` is absent, or when its single byte is not `0/1/3`; `save()` returns false when disabled or when the one-byte write fails. Declare `SettingsMenu` with `attach(SettingsStore&, AccountManager&)`, `open()`, `close()`, `active() const`, `next()`, `previous()`, `activate()`, `tick(uint32_t nowMs)`, `view() const`; leave its definitions for Task 3.

- [ ] **Step 4: Run tests to verify they pass**

Run the native suite. Expected: 89 test cases, all passing.

- [ ] **Step 5: Commit**

```bash
git add src/settings/Settings.h src/settings/Settings.cpp tests/test_all.cpp
git commit -m "feat: add orientation settings storage"
```

### Task 2: CredentialStore account operations

**Files:**
- Modify: `src/storage/CredentialStore.h`
- Modify: `src/storage/CredentialStore.cpp`
- Test: `tests/test_all.cpp`

**Interfaces:**
- Consumes: existing `readRecord`, `writeRecord`, `count`, `writeCount`, `backend_.erase`, `setPin`, `verifyPin`, `makeCredentialId`, `unwrapCredentialId`.
- Produces:
  - `struct storage::CredentialSummary { uint32_t slot; std::string rpId; std::string userName; std::string displayName; }`.
  - `bool CredentialStore::listCredentials(std::vector<CredentialSummary>& out)` — slots `0..count-1`, skip unreadable records, keep original slot numbers.
  - `bool CredentialStore::eraseCredential(uint32_t slot)` — erase the chosen record, compact later slots into earlier ones, write the new count last; return false on any backend error.
  - `bool CredentialStore::eraseCredentials()` — erase all record keys and write count 0; never touch PIN, PIN state, retries or `dev_secret`.

- [ ] **Step 1: Write failing tests**

```cpp
void test_credentialstore_list_and_erase_compacts(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes keyA = patternedBytes(32, 21, 1);
  const util::Bytes keyB = patternedBytes(32, 21, 2);
  const util::Bytes keyC = patternedBytes(32, 21, 3);
  const util::Bytes idA = store.makeCredentialId(spanOf(keyA));
  const util::Bytes idB = store.makeCredentialId(spanOf(keyB));
  const util::Bytes idC = store.makeCredentialId(spanOf(keyC));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyA, idA, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyB, idB, "b.example", "bob")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(keyC, idC, "c.example", "carol")));

  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(3, listed.size());
  TEST_ASSERT_EQUAL_UINT32(1, listed[1].slot);
  TEST_ASSERT_EQUAL_STRING("bob", listed[1].userName.c_str());

  TEST_ASSERT_TRUE(store.eraseCredential(1));
  listed.clear();
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(2, listed.size());
  TEST_ASSERT_EQUAL_UINT32(0, listed[0].slot);
  TEST_ASSERT_EQUAL_UINT32(1, listed[1].slot);
  TEST_ASSERT_EQUAL_STRING("alice", listed[0].userName.c_str());
  TEST_ASSERT_EQUAL_STRING("carol", listed[1].userName.c_str());

  storage::CredentialRecord loaded;
  TEST_ASSERT_FALSE(store.loadByCredentialId(spanOf(idB), loaded));
  TEST_ASSERT_TRUE(store.loadByCredentialId(spanOf(idC), loaded));
}

void test_credentialstore_erase_all_preserves_pin_and_secret(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());

  const util::Bytes key = patternedBytes(32, 22, 1);
  const util::Bytes id = store.makeCredentialId(spanOf(key));
  const util::Bytes pin = {0x31, 0x32, 0x33, 0x34};
  TEST_ASSERT_TRUE(store.save(sampleCredential(key, id, "a.example", "alice")));
  TEST_ASSERT_TRUE(store.setPin(spanOf(pin)));

  TEST_ASSERT_TRUE(store.eraseCredentials());
  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(0, listed.size());
  TEST_ASSERT_TRUE(store.verifyPin(spanOf(pin)));

  util::Bytes unwrapped;
  TEST_ASSERT_TRUE(store.unwrapCredentialId(spanOf(id), unwrapped));
  assertSameBytes(key, unwrapped);
}

void test_credentialstore_list_skips_corrupt_record(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes keyA = patternedBytes(32, 23, 1);
  const util::Bytes keyB = patternedBytes(32, 23, 2);
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyA, store.makeCredentialId(spanOf(keyA)), "a.example", "alice")));
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      keyB, store.makeCredentialId(spanOf(keyB)), "b.example", "bob")));

  const util::Bytes garbage{0x01};
  TEST_ASSERT_TRUE(backend.write("cred_1", spanOf(garbage)));

  std::vector<storage::CredentialSummary> listed;
  TEST_ASSERT_TRUE(store.listCredentials(listed));
  TEST_ASSERT_EQUAL_size_t(1, listed.size());
  TEST_ASSERT_EQUAL_UINT32(0, listed[0].slot);
}
```

Register all three in `main()`.

- [ ] **Step 2: Run tests to verify they fail**

Run the native suite with the documented environment. Expected: compile error on `CredentialSummary` / `listCredentials`.

- [ ] **Step 3: Implement the store methods**

Add the struct and three method declarations in `CredentialStore.h`, implement them in `CredentialStore.cpp`. Reuse `readRecord`/`writeRecord`; pre-read all surviving records before erasing keys so compaction can write forward. Do not add rollback logic and do not alter `factoryReset()`.

- [ ] **Step 4: Run tests to verify they pass**

Run the native suite. Expected: all test cases pass.

- [ ] **Step 5: Commit**

```bash
git add src/storage/CredentialStore.h src/storage/CredentialStore.cpp tests/test_all.cpp
git commit -m "feat: list and delete stored accounts"
```

### Task 3: Menu model and credential adapter

**Files:**
- Modify: `src/settings/Settings.cpp`
- Create: `src/settings/CredentialAccountManager.h`
- Create: `src/settings/CredentialAccountManager.cpp`
- Test: `tests/test_all.cpp`

**Interfaces:**
- Consumes: `settings::SettingsStore`, `settings::AccountManager`, `settings::MenuView`, `storage::CredentialStore` methods from Task 2.
- Produces:
  - `settings::SettingsMenu` implementations with the exact signatures declared in Task 1.
  - `class settings::CredentialAccountManager final : public settings::AccountManager` with `explicit CredentialAccountManager(storage::CredentialStore& store)`; `list()` maps `CredentialSummary` to `AccountEntry`; `erase(slot)` calls `eraseCredential`; `eraseAll()` calls `eraseCredentials` (never `factoryReset`).
  - Exact view strings: title `Settings`, `Orientation`, `Accounts`, `Delete account?`, `Delete all accounts?`; items `Portrait`, `Landscape A (rot 1)`, `Landscape B (rot 3)`, `Delete all`; notices `Saved`, `Not saved`, `Deleted`, `Delete failed`; footers `A=Open B=Next C=Back` and `A=Delete B/C=Back`.
  - `SettingsMenu::view().orientation` is the currently applied orientation.

- [ ] **Step 1: Write failing tests**

Add a recording fake next to the other test helpers:

```cpp
class RecordingAccountManager final : public settings::AccountManager {
 public:
  std::vector<settings::AccountEntry> entries;
  int listCalls = 0;
  int eraseCalls = 0;
  int eraseAllCalls = 0;
  uint32_t erasedSlot = 0;

  bool list(std::vector<settings::AccountEntry>& out) override {
    ++listCalls;
    out = entries;
    return true;
  }
  bool erase(uint32_t slot) override {
    ++eraseCalls;
    erasedSlot = slot;
    return true;
  }
  bool eraseAll() override {
    ++eraseAllCalls;
    return true;
  }
};
```

Then add:

```cpp
void test_settings_menu_root_navigation(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  TEST_ASSERT_FALSE(menu.active());

  menu.open();
  TEST_ASSERT_TRUE(menu.active());
  TEST_ASSERT_EQUAL_STRING("Settings", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_size_t(0, menu.view().selected);
  menu.next();
  TEST_ASSERT_EQUAL_size_t(1, menu.view().selected);
  menu.previous();
  TEST_ASSERT_EQUAL_size_t(0, menu.view().selected);
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Orientation", menu.view().title.c_str());
  menu.previous();
  TEST_ASSERT_EQUAL_STRING("Settings", menu.view().title.c_str());
  menu.previous();
  TEST_ASSERT_FALSE(menu.active());
}

void test_settings_menu_orientation_saves_and_applies(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.open();
  menu.activate();
  menu.next();
  menu.next();
  TEST_ASSERT_EQUAL_size_t(2, menu.view().selected);
  menu.activate();
  TEST_ASSERT_TRUE(settings.load() == settings::Orientation::LandscapeB);
  TEST_ASSERT_EQUAL_STRING("Settings", menu.view().title.c_str());
  TEST_ASSERT_TRUE(menu.view().orientation == settings::Orientation::LandscapeB);
  TEST_ASSERT_EQUAL_STRING("Saved", menu.view().notice.c_str());
}

void test_settings_menu_accounts_window_and_delete_one(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  for (uint32_t i = 0; i < 6; ++i) {
    settings::AccountEntry entry;
    entry.slot = i;
    entry.rpId = "site" + std::to_string(i) + ".example";
    entry.userName = "user" + std::to_string(i);
    accounts.entries.push_back(entry);
  }
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.tick(0);
  menu.open();
  menu.next();
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(1, accounts.listCalls);

  for (int i = 0; i < 6; ++i) {
    menu.next();
  }
  TEST_ASSERT_EQUAL_size_t(3, menu.view().windowStart);
  TEST_ASSERT_EQUAL_size_t(3, menu.view().selected);
  TEST_ASSERT_EQUAL_size_t(4, menu.view().items.size());
  TEST_ASSERT_TRUE(menu.view().moreAbove);
  TEST_ASSERT_FALSE(menu.view().moreBelow);

  for (int i = 0; i < 6; ++i) {
    menu.previous();
  }
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Delete account?", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(0, accounts.eraseCalls);
  menu.next();  // B cancels the destructive confirmation.
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(0, accounts.eraseCalls);

  menu.activate();
  menu.activate();
  TEST_ASSERT_EQUAL_INT(1, accounts.eraseCalls);
  TEST_ASSERT_EQUAL_UINT32(0, accounts.erasedSlot);
  TEST_ASSERT_EQUAL_STRING("Accounts", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_STRING("Deleted", menu.view().notice.c_str());
  menu.tick(1500);
  TEST_ASSERT_EQUAL_STRING("", menu.view().notice.c_str());
}

void test_settings_menu_delete_all_requires_confirmation(void) {
  storage::MemoryStorageBackend backend;
  settings::SettingsStore settings(backend);
  settings.enable(true);
  RecordingAccountManager accounts;
  settings::AccountEntry entry;
  entry.slot = 4;
  entry.rpId = "a.example";
  entry.userName = "alice";
  accounts.entries.push_back(entry);
  settings::SettingsMenu menu;
  menu.attach(settings, accounts);
  menu.open();
  menu.next();
  menu.activate();
  menu.next();  // "Delete all" follows the single account.
  menu.activate();
  TEST_ASSERT_EQUAL_STRING("Delete all accounts?", menu.view().title.c_str());
  TEST_ASSERT_EQUAL_INT(0, accounts.eraseAllCalls);
  menu.activate();
  TEST_ASSERT_EQUAL_INT(1, accounts.eraseAllCalls);
  TEST_ASSERT_EQUAL_STRING("Deleted", menu.view().notice.c_str());
}

void test_credential_account_manager_maps_store_records(void) {
  crypto::FakeCrypto fake;
  storage::MemoryStorageBackend backend;
  storage::CredentialStore store(fake, backend);
  TEST_ASSERT_TRUE(store.init());
  const util::Bytes key = patternedBytes(32, 24, 1);
  TEST_ASSERT_TRUE(store.save(sampleCredential(
      key, store.makeCredentialId(spanOf(key)), "a.example", "alice")));
  settings::CredentialAccountManager manager(store);

  std::vector<settings::AccountEntry> entries;
  TEST_ASSERT_TRUE(manager.list(entries));
  TEST_ASSERT_EQUAL_size_t(1, entries.size());
  TEST_ASSERT_EQUAL_UINT32(0, entries[0].slot);
  TEST_ASSERT_EQUAL_STRING("a.example", entries[0].rpId.c_str());
  TEST_ASSERT_EQUAL_STRING("alice", entries[0].userName.c_str());
  TEST_ASSERT_TRUE(manager.erase(0));
  TEST_ASSERT_TRUE(manager.eraseAll());

  std::vector<storage::CredentialSummary> remaining;
  TEST_ASSERT_TRUE(store.listCredentials(remaining));
  TEST_ASSERT_EQUAL_size_t(0, remaining.size());
}
```

Register all five in `main()`.

- [ ] **Step 2: Run tests to verify they fail**

Run the native suite with the documented environment. Expected: compile error, `SettingsMenu` has no definition / `CredentialAccountManager` missing.

- [ ] **Step 3: Implement the state machine and adapter**

Implement `SettingsMenu` in `src/settings/Settings.cpp` with states `Closed`, `Root`, `Orientation`, `Accounts`, `ConfirmOne`, `ConfirmAll`; cursor plus a 4-item window computed from the cursor; `noticeUntil = lastTick + 1500`, cleared when `nowMs >= noticeUntil` or on any button. `activate()` in `Orientation` saves through `SettingsStore` and sets `Saved`/`Not saved`; in `ConfirmOne`/`ConfirmAll` it calls exactly one `AccountManager` method and sets `Deleted`/`Delete failed`. Implement `CredentialAccountManager` in the new files. Do not call `factoryReset()` from the adapter.

- [ ] **Step 4: Run tests to verify they pass**

Run the native suite. Expected: all test cases pass.

- [ ] **Step 5: Commit**

```bash
git add src/settings/Settings.cpp src/settings/CredentialAccountManager.h src/settings/CredentialAccountManager.cpp tests/test_all.cpp
git commit -m "feat: add testable settings menu state machine"
```

### Task 4: Wire the menu into the device UI

**Files:**
- Modify: `src/ui/StatusFormat.h`
- Modify: `src/ui/M5Ui.h`
- Modify: `src/ui/M5Ui.cpp`
- Modify: `src/main.cpp`
- Modify: `README.md`
- Test: `tests/test_all.cpp`

**Interfaces:**
- Consumes: `settings::SettingsStore`, `settings::CredentialAccountManager`, `settings::SettingsMenu`, `settings::MenuView`, `settings::rotationFor` from Tasks 1–3.
- Produces:
  - `std::vector<std::string> ui::idleFooterLines()` returning exactly `{"A hold=Settings", "C hold=Power off"}`.
  - `void M5Ui::begin(settings::SettingsStore& settings, settings::CredentialAccountManager& accounts)`.
  - `void M5Ui::poll()` for the idle A-hold gesture.
  - `M5Ui` draws `Screen::Menu` from `menu_.view()` with the selected row highlighted and the same status bar/footer as other screens.

- [ ] **Step 1: Write the failing footer test**

```cpp
void test_idle_footer_has_settings_hint(void) {
  const std::vector<std::string> lines = ui::idleFooterLines();
  TEST_ASSERT_EQUAL_size_t(2, lines.size());
  TEST_ASSERT_EQUAL_STRING("A hold=Settings", lines[0].c_str());
  TEST_ASSERT_EQUAL_STRING("C hold=Power off", lines[1].c_str());
}
```

Register it in `main()`. Run the native suite with the documented environment. Expected: compile error, `idleFooterLines` is not a member of `ui`.

- [ ] **Step 2: Implement the footer helper and menu UI**

Add `idleFooterLines()` to `src/ui/StatusFormat.h`. In `M5Ui.h` add `Screen::Menu`, `poll()`, `runSettings()`, `drawMenu(const settings::MenuView&)`, members for the two references, `settings::SettingsMenu menu_` and `settings::Orientation appliedOrientation_`. In `M5Ui.cpp`:
- `begin(...)` attaches both dependencies, loads orientation through `SettingsStore::load()`, applies `rotationFor()` before the first `redraw()`, and keeps the current idle body from `ui::idleBodyLines()`;
- `drawScreen()` draws idle footer lines directly and routes `Screen::Menu` to `drawMenu()`;
- `poll()` opens the menu only when `ready_`, `screen_ == Screen::Idle`, settings are enabled and A was held for 1000 ms;
- `runSettings()` loops with `M5.update()`, gives `C hold` priority, feeds A/B/C and `tick(millis())` to the model, pumps `activeInstance()->loop()` and `consumeCancelRequest()`, redraws when the view changes, applies a changed orientation with `setRotation()`, and exits when the model closes;
- `showStatus()`, `confirm()`, `selectAccount()` and `showIdle()` close the model on entry so host requests interrupt settings.

Keep partial `drawStatusBar()` / `drawFooter()` refresh unchanged.

- [ ] **Step 3: Wire `main.cpp` and documentation**

Instantiate `settings::SettingsStore settingsStore(storageBackend)` and `settings::CredentialAccountManager accountManager(credentialStore)`. In `setup()`, call `storageBackend.begin()` before `m5Ui.begin(settingsStore, accountManager)`, call `settingsStore.enable(storageReady)`, and keep the existing fail-closed BLE startup checks. In `loop()`, call `m5Ui.poll()` when BLE is running. Update `README.md` with the A-hold gesture, the three orientations and account deletion semantics.

- [ ] **Step 4: Verify**

Run the native suite (expected: all test cases passing), then in a shell without `GCC_EXEC_PREFIX` run `python -m platformio run -e m5stack-stickc-plus2` and `python -m platformio run -e selftest`. Both builds must report SUCCESS.

- [ ] **Step 5: Flash and accept on hardware**

Flash `.pio/build/m5stack-stickc-plus2/firmware.bin` to `COM5`. Ask the device owner to confirm: A hold opens the menu only from `Waiting for a client...` and the footer shows the hint; A hold during a CTAP prompt does not open it; the three orientations apply immediately and survive reboot; 25 accounts are reachable by B/C; deleting one and all works; after `Delete all` a fresh registration/authentication in Chrome succeeds and the account list is empty; the status bar is visible on every menu screen.

- [ ] **Step 6: Commit**

```bash
git add src/ui/StatusFormat.h src/ui/M5Ui.h src/ui/M5Ui.cpp src/main.cpp README.md tests/test_all.cpp
git commit -m "feat: open settings menu from idle"
```
