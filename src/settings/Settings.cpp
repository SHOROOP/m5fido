#include "Settings.h"

namespace settings {

namespace {

constexpr char kOrientationKey[] = "uirot";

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

}  // namespace settings
