#pragma once

#include <string>

namespace ui {

constexpr int kStatusBarHeight = 18;

struct StatusCardRect {
  int x;
  int y;
  int width;
  int height;
};

// Geometry for the request card: keep the status bar and the two footer lines
// clear on both 240x135 and 135x240 displays.
inline StatusCardRect statusCardRect(int displayWidth, int displayHeight) {
  return {3, kStatusBarHeight + 3, displayWidth - 6,
          displayHeight - kStatusBarHeight - 25};
}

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
