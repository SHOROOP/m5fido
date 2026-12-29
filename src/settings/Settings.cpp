#include "Settings.h"

namespace settings {

namespace {

constexpr char kOrientationKey[] = "uirot";
constexpr char kSoundKey[] = "snd";
constexpr char kBleBondMigrationKey[] = "blemig";
constexpr uint32_t kNoticeDurationMs = 1500;
constexpr size_t kAccountWindow = 4;

constexpr const char* kRootFooter = "A=Open B=Next C=Back";
constexpr const char* kConfirmFooter = "A=Delete B/C=Back";

Orientation orientationAt(size_t index) {
  switch (index) {
    case 0:
      return Orientation::Portrait;
    case 1:
      return Orientation::LandscapeA;
    default:
      return Orientation::LandscapeB;
  }
}

size_t orientationIndex(Orientation orientation) {
  switch (orientation) {
    case Orientation::Portrait:
      return 0;
    case Orientation::LandscapeA:
      return 1;
    default:
      return 2;
  }
}

const char* orientationLabel(Orientation orientation) {
  switch (orientation) {
    case Orientation::Portrait:
      return "Portrait";
    case Orientation::LandscapeA:
      return "Landscape A (rot 1)";
    default:
      return "Landscape B (rot 3)";
  }
}

const char* soundRowLabel(bool enabled) {
  return enabled ? "Sound: On" : "Sound: Off";
}

}  // namespace

SettingsStore::SettingsStore(storage::StorageBackend& backend)
    : backend_(backend) {}

Orientation SettingsStore::load() {
  if (!enabled_) {
    return kDefaultOrientation;
  }
  util::Bytes raw;
  if (!backend_.read(kOrientationKey, raw) || raw.size() != 1) {
    return kDefaultOrientation;
  }
  switch (raw[0]) {
    case 0:
      return Orientation::Portrait;
    case 1:
      return Orientation::LandscapeA;
    case 3:
      return Orientation::LandscapeB;
    default:
      return kDefaultOrientation;
  }
}

bool SettingsStore::save(Orientation value) {
  if (!enabled_) {
    return false;
  }
  const util::Bytes raw{rotationFor(value)};
  return backend_.write(kOrientationKey, util::ByteSpan(raw.data(), raw.size()));
}

bool SettingsStore::soundEnabled() const {
  if (!enabled_) {
    return true;
  }
  util::Bytes raw;
  if (!backend_.read(kSoundKey, raw) || raw.size() != 1) {
    return true;
  }
  return raw[0] != 0;
}

bool SettingsStore::saveSoundEnabled(bool value) {
  if (!enabled_) {
    return false;
  }
  const util::Bytes raw{static_cast<uint8_t>(value ? 1 : 0)};
  return backend_.write(kSoundKey, util::ByteSpan(raw.data(), raw.size()));
}

bool SettingsStore::bleBondsMigrated() const {
  if (!enabled_) {
    return false;
  }
  util::Bytes raw;
  if (!backend_.read(kBleBondMigrationKey, raw) || raw.size() != 1) {
    return false;
  }
  return raw[0] == 1;
}

bool SettingsStore::saveBleBondsMigrated(bool value) {
  if (!enabled_) {
    return false;
  }
  const util::Bytes raw{static_cast<uint8_t>(value ? 1 : 0)};
  return backend_.write(kBleBondMigrationKey,
                        util::ByteSpan(raw.data(), raw.size()));
}

void SettingsMenu::attach(SettingsStore& settings, AccountManager& accounts) {
  settings_ = &settings;
  accounts_ = &accounts;
}

void SettingsMenu::open() {
  if (settings_ == nullptr || accounts_ == nullptr) {
    return;
  }
  state_ = State::Root;
  cursor_ = 0;
  entries_.clear();
  accountsFresh_ = false;
  orientation_ = settings_->load();
  clearNotice();
}

void SettingsMenu::close() {
  state_ = State::Closed;
  cursor_ = 0;
  accountsFresh_ = false;
  clearNotice();
}

bool SettingsMenu::active() const { return state_ != State::Closed; }

size_t SettingsMenu::itemCount() const {
  switch (state_) {
    case State::Root:
      return 3;
    case State::Orientation:
      return 3;
    case State::Sound:
      return 2;
    case State::Accounts:
      return entries_.size() + 1;  // The last row deletes stored accounts only.
    case State::ConfirmOne:
    case State::ConfirmAll:
      return 1;
    default:
      return 0;
  }
}

void SettingsMenu::enterRoot(size_t selected) {
  state_ = State::Root;
  cursor_ = selected;
  // Keep the snapshot, but not its freshness: leaving Accounts invalidates the
  // delete-all gate until a successful list in this visit.
  accountsFresh_ = false;
}

bool SettingsMenu::refreshAccounts() {
  if (accounts_ == nullptr) {
    return false;
  }
  std::vector<AccountEntry> listed;
  if (!accounts_->list(listed)) {
    // Keep the previous snapshot: a read failure must not look like an empty
    // account store. The caller reports it with a notice instead.
    return false;
  }
  entries_ = listed;
  return true;
}

void SettingsMenu::setNotice(const char* text) {
  notice_ = text;
  noticeUntil_ = lastTick_ + kNoticeDurationMs;
}

Orientation SettingsMenu::selectedOrientation() const {
  return orientationAt(cursor_ < 3 ? cursor_ : 2);
}

std::string SettingsMenu::accountLabel(size_t index) const {
  if (index >= entries_.size()) {
    return "Delete stored accounts only";
  }
  const AccountEntry& entry = entries_[index];
  return std::to_string(index + 1) + "  " + entry.rpId + " / " +
         entry.userName;
}

void SettingsMenu::next() {
  if (!active()) {
    return;
  }
  clearNotice();
  if (state_ == State::ConfirmOne || state_ == State::ConfirmAll) {
    state_ = State::Accounts;
    return;
  }
  const size_t total = itemCount();
  if (cursor_ + 1 < total) {
    ++cursor_;
  }
}

void SettingsMenu::previous() {
  if (!active()) {
    return;
  }
  clearNotice();
  switch (state_) {
    case State::Root:
      if (cursor_ > 0) {
        --cursor_;
      } else {
        close();
      }
      return;
    case State::Orientation:
      if (cursor_ > 0) {
        --cursor_;
      } else {
        enterRoot(0);
      }
      return;
    case State::Sound:
      if (cursor_ > 0) {
        --cursor_;
      } else {
        enterRoot(1);
      }
      return;
    case State::Accounts:
      if (cursor_ > 0) {
        --cursor_;
      } else {
        enterRoot(2);
      }
      return;
    case State::ConfirmOne:
    case State::ConfirmAll:
      state_ = State::Accounts;
      return;
    default:
      return;
  }
}

void SettingsMenu::activate() {
  if (!active()) {
    return;
  }
  clearNotice();
  switch (state_) {
    case State::Root:
      if (cursor_ == 0) {
        state_ = State::Orientation;
        cursor_ = orientationIndex(orientation_);
      } else if (cursor_ == 1) {
        state_ = State::Sound;
        cursor_ = settings_ != nullptr && settings_->soundEnabled() ? 0 : 1;
      } else {
        state_ = State::Accounts;
        cursor_ = 0;
        accountsFresh_ = refreshAccounts();
        if (!accountsFresh_) {
          setNotice("List failed");
        }
      }
      return;
    case State::Orientation: {
      // Apply for this session even if the write fails; the notice reports it.
      orientation_ = selectedOrientation();
      const bool saved = settings_ != nullptr && settings_->save(orientation_);
      enterRoot(0);
      setNotice(saved ? "Saved" : "Not saved");
      return;
    }
    case State::Sound: {
      const bool enabled = cursor_ == 0;
      const bool saved = settings_ != nullptr && settings_->saveSoundEnabled(enabled);
      enterRoot(1);
      setNotice(saved ? "Saved" : "Not saved");
      return;
    }
    case State::Accounts:
      if (cursor_ < entries_.size()) {
        confirmSlot_ = entries_[cursor_].slot;
        confirmLabel_ = accountLabel(cursor_);
        state_ = State::ConfirmOne;
      } else {
        state_ = State::ConfirmAll;
      }
      return;
    case State::ConfirmOne: {
      const bool erased = accounts_ != nullptr && accounts_->erase(confirmSlot_);
      accountsFresh_ = refreshAccounts();
      if (erased && !accountsFresh_) {
        entries_.clear();
        cursor_ = 0;
        setNotice("Refresh failed");
        state_ = State::Accounts;
        return;
      }
      state_ = State::Accounts;
      if (cursor_ >= itemCount() && cursor_ > 0) {
        --cursor_;
      }
      setNotice(erased ? "Deleted" : "Delete failed");
      return;
    }
    case State::ConfirmAll: {
      if (!accountsFresh_) {
        state_ = State::Accounts;
        setNotice("List failed");
        return;
      }
      const bool erased = accounts_ != nullptr && accounts_->eraseAll();
      accountsFresh_ = refreshAccounts();
      if (erased && !accountsFresh_) {
        entries_.clear();
        cursor_ = 0;
        setNotice("Refresh failed");
        state_ = State::Accounts;
        return;
      }
      state_ = State::Accounts;
      cursor_ = 0;
      setNotice(erased ? "Deleted" : "Delete failed");
      return;
    }
    default:
      return;
  }
}

void SettingsMenu::tick(uint32_t nowMs) {
  lastTick_ = nowMs;
  if (!notice_.empty() &&
      static_cast<uint32_t>(nowMs - noticeUntil_) < 0x80000000u) {
    notice_.clear();
  }
}

MenuView SettingsMenu::view() const {
  MenuView view;
  view.orientation = orientation_;
  view.selected = cursor_;
  view.notice = notice_;

  switch (state_) {
    case State::Root:
      view.title = "Settings";
      view.items = {"Orientation",
                    soundRowLabel(settings_ != nullptr && settings_->soundEnabled()),
                    "Accounts"};
      view.footer = kRootFooter;
      return view;
    case State::Sound:
      view.title = "Sound";
      view.items = {"On", "Off"};
      view.footer = kRootFooter;
      return view;
    case State::Orientation:
      view.title = "Orientation";
      view.items = {orientationLabel(Orientation::Portrait),
                    orientationLabel(Orientation::LandscapeA),
                    orientationLabel(Orientation::LandscapeB)};
      view.footer = kRootFooter;
      return view;
    case State::Accounts: {
      view.title = "Accounts";
      view.footer = kRootFooter;
      const size_t total = itemCount();
      const size_t start = cursor_ < kAccountWindow
                               ? 0
                               : cursor_ - (kAccountWindow - 1);
      const size_t end = start + kAccountWindow < total ? start + kAccountWindow
                                                        : total;
      for (size_t i = start; i < end; ++i) {
        view.items.push_back(accountLabel(i));
      }
      view.selected = cursor_ - start;
      view.windowStart = start;
      view.moreAbove = start > 0;
      view.moreBelow = end < total;
      return view;
    }
    case State::ConfirmOne:
      view.title = "Delete account?";
      view.items = {confirmLabel_};
      view.selected = 0;
      view.footer = kConfirmFooter;
      return view;
    case State::ConfirmAll:
      view.title = "Delete stored accounts only?";
      view.items = {"PIN and device secret stay intact"};
      view.selected = 0;
      view.footer = kConfirmFooter;
      return view;
    default:
      view.selected = 0;
      return view;
  }
}

}  // namespace settings
