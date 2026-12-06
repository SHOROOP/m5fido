#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ui {

// Text below the status bar on the idle screen. BLE state belongs to the bar,
// so the idle body carries only the waiting hint.
inline std::vector<std::string> idleBodyLines() {
  return {"Waiting for a client..."};
}

// Both lines are printed in the footer strip on the idle screen. The first one
// is the only visible hint that a long A press opens the settings menu.
inline std::vector<std::string> idleFooterLines() {
  return {"A hold=Settings", "C hold=Power off"};
}

constexpr int kStatusBarHeight = 18;

struct StatusCardRect {
  int x;
  int y;
  int width;
  int height;
};

// Region redrawn when only the battery/BLE indicators change. It stops above
// the request card so a status update never clears the prompt text.
struct StatusBarRect {
  int x;
  int y;
  int width;
  int height;
};

// Region redrawn when only the account-picker countdown changes. It starts at
// the card's bottom edge, leaving the card frame and its text untouched.
struct FooterRect {
  int x;
  int y;
  int width;
  int height;
};

inline StatusBarRect statusBarRect(int displayWidth) {
  return {0, 0, displayWidth, kStatusBarHeight};
}

constexpr int kFooterHeight = 22;

inline FooterRect footerRect(int displayWidth, int displayHeight) {
  return {0, displayHeight - kFooterHeight, displayWidth, kFooterHeight};
}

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

// Limit already-wrapped lines to what fits the card body. Separator lines are
// dropped first; when truncation is unavoidable the last line is ellipsized.
// `measure` reports pixel width, as in wrapTextByWidth().
template <typename Measure>
std::vector<std::string> fitCardLines(const std::vector<std::string>& lines,
                                      int maxLines, int maxWidth,
                                      Measure measure) {
  if (maxLines <= 0) {
    return {};
  }
  if (lines.size() <= static_cast<size_t>(maxLines)) {
    return lines;
  }

  std::vector<std::string> dense;
  for (size_t i = 0; i < lines.size(); ++i) {
    if (!lines[i].empty()) {
      dense.push_back(lines[i]);
    }
  }
  const std::vector<std::string>& source = dense.empty() ? lines : dense;
  size_t count = source.size();
  if (count > static_cast<size_t>(maxLines)) {
    count = static_cast<size_t>(maxLines);
  }
  std::vector<std::string> result(source.begin(), source.begin() + count);

  const std::string ellipsis = "...";
  std::string last = result.back();
  while (!last.empty() && measure(last + ellipsis) > maxWidth) {
    last.pop_back();
  }
  result.back() = last + ellipsis;
  return result;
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

// Status-bar sampling has its own timer: CTAP keepalives stop when a prompt
// closes, while the host may disconnect at any time afterwards. Subtraction is
// wrap-safe, as for millis() itself.
inline bool statusRefreshDue(uint32_t now, uint32_t last, uint32_t interval) {
  return interval > 0 && static_cast<uint32_t>(now - last) >= interval;
}

constexpr uint32_t kStatusDisplayMs = 5000;

inline bool statusScreenExpired(uint32_t now, uint32_t shownAt) {
  return statusRefreshDue(now, shownAt, kStatusDisplayMs);
}

// What the bar paints: only these two values can change without a screen
// redraw. A disconnect after a CTAP response must repaint just as a battery
// change does.
struct StatusSnapshot {
  int batteryLevel;
  bool bleConnected;
};

inline bool statusSnapshotChanged(const StatusSnapshot& cached,
                                  const StatusSnapshot& current) {
  return cached.batteryLevel != current.batteryLevel ||
         cached.bleConnected != current.bleConnected;
}

// The battery percent comes from a single unfiltered ADC shot and jitters
// ±1-2% under BLE load; 1% is only 8.5 mV. Adopt a new value only after it
// holds for kBatteryStableSamples consecutive samples (3 s at the 100 ms
// poll), or immediately on a swing of kBatteryJumpPercent (charger events).
// Error readings (raw < 0) never take the fast path, so a single ADC glitch
// cannot blank the bar to "--".
struct BatteryLevelFilter {
  int shown = -1;
  int candidate = -1;
  uint8_t stable = 0;
};

constexpr uint8_t kBatteryStableSamples = 30;
constexpr int kBatteryJumpPercent = 10;

inline bool batteryFilterUpdate(BatteryLevelFilter& f, int raw) {
  if (f.shown < 0 && raw >= 0) {
    f.shown = raw;
    f.candidate = raw;
    f.stable = 0;
    return true;
  }
  if (raw == f.shown) {
    f.candidate = f.shown;
    f.stable = 0;
    return false;
  }
  if (raw == f.candidate) {
    if (f.stable < 255) {
      ++f.stable;
    }
  } else {
    f.candidate = raw;
    f.stable = 1;
  }
  const int delta = raw > f.shown ? raw - f.shown : f.shown - raw;
  if (f.stable >= kBatteryStableSamples ||
      (raw >= 0 && delta >= kBatteryJumpPercent)) {
    f.shown = raw;
    f.candidate = raw;
    f.stable = 0;
    return true;
  }
  return false;
}

// A hold that began while a CTAP screen was active must not open settings on
// release after that screen closes. `holdBlocked` stays set until A is seen
// released with no pending hold event.
inline bool settingsHoldAllowed(bool idle, bool enabled, bool menuActive,
                                bool holdBlocked, bool holdDetected) {
  return idle && enabled && !menuActive && !holdBlocked && holdDetected;
}

// Shorten a single menu row to the card width without changing its row count,
// so the selected-row highlight keeps pointing at the same menu item.
template <typename Measure>
std::string clipLineToWidth(const std::string& text, int maxWidth,
                            Measure measure) {
  if (maxWidth <= 0 || measure(text) <= maxWidth) {
    return text;
  }
  const std::string ellipsis = "...";
  std::string clipped = text;
  while (!clipped.empty() && measure(clipped + ellipsis) > maxWidth) {
    clipped.pop_back();
  }
  return clipped + ellipsis;
}

struct ScrollMarkerPlacement {
  int x;
  int y;
};

// Put the markers on the second footer row, right of "C hold=Power off".
// The first row already uses the full width on a 135 px portrait display; a
// fixed x there would overwrite the pinned "A=Open B=Next C=Back" hint.
template <typename Measure>
ScrollMarkerPlacement scrollMarkerPlacement(int displayWidth, int displayHeight,
                                            const std::string& markers,
                                            Measure measure) {
  return {displayWidth - 4 - measure(markers), displayHeight - 8};
}

// Scroll affordance printed in the menu footer. The two flags come from the
// account-list window; keeping the text here lets the native suite verify all
// four combinations without depending on the display.
inline std::string scrollMarkers(bool moreAbove, bool moreBelow) {
  if (moreAbove && moreBelow) {
    return "^v";
  }
  if (moreAbove) {
    return "^";
  }
  if (moreBelow) {
    return "v";
  }
  return "";
}

}  // namespace ui
