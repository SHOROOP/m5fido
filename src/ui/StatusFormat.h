#pragma once

#include <string>
#include <vector>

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

// Split text into lines that fit maxWidth pixels. `measure` reports the pixel
// width of a candidate substring; M5Ui supplies M5.Display.textWidth().
template <typename Measure>
std::vector<std::string> wrapTextByWidth(const std::string& text, int maxWidth,
                                         Measure measure) {
  std::vector<std::string> lines;
  size_t start = 0;
  while (start < text.size()) {
    size_t end = start + 1;
    while (end <= text.size() &&
           measure(text.substr(start, end - start)) <= maxWidth) {
      ++end;
    }
    if (end > start + 1) {
      --end;
    }
    lines.push_back(text.substr(start, end - start));
    start = end;
  }
  return lines;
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
