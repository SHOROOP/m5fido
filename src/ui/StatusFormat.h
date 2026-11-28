#pragma once

#include <string>

namespace ui {

// Formatting for the M5Stick status bar. This header stays free of
// Arduino/M5Unified dependencies so the rules can be tested natively.

inline std::string formatBatteryPercent(int level) {
  if (level < 0 || level > 100) {
    return "--";
  }
  return std::to_string(level) + "%";
}

inline bool batteryLevelIsLow(int level) {
  return level >= 0 && level <= 30;
}

inline const char* bleStateLabel(bool connected) {
  return connected ? "connected" : "advertising";
}

}  // namespace ui
