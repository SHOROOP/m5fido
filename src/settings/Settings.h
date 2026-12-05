#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "../storage/StorageBackend.h"

namespace settings {

// The three screen orientations supported by M5Unified. The values are the
// rotation values passed to M5.Display.setRotation().
enum class Orientation : uint8_t { Portrait, LandscapeA, LandscapeB };

constexpr Orientation kDefaultOrientation = Orientation::LandscapeA;

constexpr uint8_t rotationFor(Orientation orientation) {
  return orientation == Orientation::Portrait
             ? 0
             : (orientation == Orientation::LandscapeA ? 1 : 3);
}

// Only public account metadata reaches the UI. `slot` is the CredentialStore
// record index used by AccountManager::erase().
struct AccountEntry {
  uint32_t slot;
  std::string rpId;
  std::string userName;
  std::string displayName;
};

class AccountManager {
 public:
  virtual ~AccountManager() = default;
  virtual bool list(std::vector<AccountEntry>& out) = 0;
  virtual bool erase(uint32_t slot) = 0;
  virtual bool eraseAll() = 0;
};

struct MenuView {
  std::string title;
  std::vector<std::string> items;
  size_t selected = 0;
  size_t windowStart = 0;
  bool moreAbove = false;
  bool moreBelow = false;
  Orientation orientation = kDefaultOrientation;
  std::string footer;
  std::string notice;
};

// Stores the chosen orientation in the existing StorageBackend. Disabled
// until enable(true): calling read/write on an unopened NVS backend is unsafe.
class SettingsStore {
 public:
  explicit SettingsStore(storage::StorageBackend& backend);

  void enable(bool value) { enabled_ = value; }
  bool enabled() const { return enabled_; }

  Orientation load();
  bool save(Orientation value);

  // Sound preference defaults to on when the key is missing or corrupt.
  bool soundEnabled() const;
  bool saveSoundEnabled(bool value);

  // True only after the one-time removal of pre-MITM BLE bonds succeeded.
  // A missing, unreadable or corrupt key keeps the migration pending.
  bool bleBondsMigrated() const;
  bool saveBleBondsMigrated(bool value);

 private:
  storage::StorageBackend& backend_;
  bool enabled_ = false;
};

// Hardware-independent state machine. M5Ui renders view() and forwards
// button presses; time is injected through tick() so native tests can drive
// notice expiry without a real clock.
class SettingsMenu {
 public:
  void attach(SettingsStore& settings, AccountManager& accounts);
  void open();
  void close();
  bool active() const;
  void next();
  void previous();
  void activate();
  void tick(uint32_t nowMs);
  MenuView view() const;

 private:
  enum class State { Closed, Root, Orientation, Sound, Accounts, ConfirmOne, ConfirmAll };

  size_t itemCount() const;
  void enterRoot(size_t selected);
  bool refreshAccounts();
  void setNotice(const char* text);
  void clearNotice() { notice_.clear(); }
  Orientation selectedOrientation() const;
  std::string accountLabel(size_t index) const;

  SettingsStore* settings_ = nullptr;
  AccountManager* accounts_ = nullptr;
  State state_ = State::Closed;
  size_t cursor_ = 0;
  std::vector<AccountEntry> entries_;
  // True only after refreshAccounts() succeeded in the current menu session;
  // gates the destructive delete-all action.
  bool accountsFresh_ = false;
  uint32_t confirmSlot_ = 0;
  std::string confirmLabel_;
  Orientation orientation_ = kDefaultOrientation;
  uint32_t lastTick_ = 0;
  uint32_t noticeUntil_ = 0;
  std::string notice_;
};

}  // namespace settings
