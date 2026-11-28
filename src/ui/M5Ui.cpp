#include "M5Ui.h"

#include <climits>
#include <cstdio>

#include <Arduino.h>
#include <M5Unified.h>

// The only firmware-side consumer of the BLE transport handle. Keep CTAP and
// dispatch out of the UI: this is solely a KEEPALIVE notification.
#include "../ble/FidoBle.h"

namespace {

// FIDO clients expect periodic KEEPALIVEs while a prompt is pending. FidoBle
// emits PROCESSING (0x01) before dispatch, but loop() cannot run while a
// blocking UI waits for a button, so the UI sends UPNEEDED (0x02) itself.
constexpr uint32_t kKeepaliveIntervalMs = 100;
constexpr uint32_t kPollDelayMs = 10;
constexpr uint32_t kPowerOffHoldMs = 1000;

constexpr uint32_t kBlack = 0x000000u;
constexpr uint32_t kWhite = 0xFFFFFFu;

bool powerOffRequested() {
  return M5.BtnC.wasHold() || M5.BtnC.wasReleaseFor(kPowerOffHoldMs);
}

}  // namespace

namespace ui {

M5Ui::M5Ui() : ready_(false) {}

void M5Ui::begin() {
  ready_ = false;
  // M5Unified only registers the primary display when its init succeeds.
  if (M5.getDisplayCount() == 0) {
    Serial.println("FIDO: no M5 display detected");
    return;
  }

  // ST7789V2 is physically 135x240, but M5Unified may rotate it to 240x135.
  // Read the live axes instead of assuming which one is width; every layout
  // calculation below derives from width()/height().
  const int width = M5.Display.width();
  const int height = M5.Display.height();
  if (width <= 0 || height <= 0) {
    Serial.println("FIDO: display has invalid dimensions");
    return;
  }

  drawIdle();
  ready_ = true;
}

void M5Ui::sendUpNeeded() const {
  fido_ble::FidoBle* ble = fido_ble::activeInstance();
  if (ble != nullptr) {
    ble->sendKeepalive(0x02);
  }
}

void M5Ui::powerOff() {
  // HOLD is kept HIGH everywhere else; pulling it LOW cuts the M5Stick rail.
  // Never return to CTAP processing after starting a power-off.
  digitalWrite(4, LOW);
  for (;;) {
    delay(kPollDelayMs);
  }
}

void M5Ui::drawWrapped(const std::string& text) {
  const int maxWidth = M5.Display.width() - 8;
  size_t start = 0;
  while (start < text.size()) {
    size_t end = text.size();
    while (end > start + 1 &&
           M5.Display.textLength(text.substr(start, end - start).c_str(),
                                 0x7FFFFFFF) > maxWidth) {
      --end;
    }
    M5.Display.println(text.substr(start, end - start).c_str());
    start = end;
  }
}

void M5Ui::drawPrompt(const std::string& title, const std::string& detail,
                      const char* footer) {
  const int height = M5.Display.height();
  M5.Display.fillScreen(kBlack);
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setTextSize(1);
  M5.Display.setCursor(4, 4);
  drawWrapped(title);
  M5.Display.println();
  drawWrapped(detail);
  if (!status_.empty()) {
    M5.Display.println();
    drawWrapped(status_);
  }
  M5.Display.setCursor(4, height - 20);
  M5.Display.println(footer);
  M5.Display.println("C hold=Power off");
}

void M5Ui::drawStatus(const std::string& text) {
  M5.Display.fillScreen(kBlack);
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setTextSize(1);
  M5.Display.setCursor(4, 4);
  M5.Display.println("Status");
  drawWrapped(text);
  M5.Display.setCursor(4, M5.Display.height() - 10);
  M5.Display.println("C hold=Power off");
}

void M5Ui::drawIdle() {
  M5.Display.fillScreen(kBlack);
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setTextSize(1);
  M5.Display.setCursor(4, 4);
  M5.Display.println("Bluetooth ready");
}

void M5Ui::showIdle() {
  if (!ready_) {
    return;
  }
  status_.clear();
  drawIdle();
}

void M5Ui::showStatus(const std::string& text) {
  status_ = text;
  if (!ready_) {
    // Do not echo arbitrary status text (or anything derived from secrets) to
    // Serial; the reject-only fallback in main.cpp handles logging.
    Serial.println("FIDO: display unavailable; status screen suppressed");
    return;
  }
  drawStatus(text);
}

ui::UiResult M5Ui::confirm(const char* title, const std::string& rpId,
                           const std::string& user) {
  if (!ready_) {
    Serial.println("FIDO: display unavailable; rejecting confirmation");
    return UiResult::Rejected;
  }

  const std::string heading = std::string(title) + " " + rpId + "?";
  drawPrompt(heading, std::string("User: ") + user, "A=Confirm  B=Reject");
  const uint32_t start = millis();
  uint32_t lastKeepalive = start;

  // Send UPNEEDED before the first blocking button read, then keep the host
  // alive for the whole 30 s window.
  sendUpNeeded();
  for (;;) {
    M5.update();
    if (powerOffRequested()) {
      powerOff();
    }
    if (M5.BtnA.wasClicked()) {
      return UiResult::Approved;
    }
    if (M5.BtnB.wasClicked()) {
      return UiResult::Rejected;
    }

    const uint32_t now = millis();
    if (static_cast<uint32_t>(now - lastKeepalive) >= kKeepaliveIntervalMs) {
      sendUpNeeded();
      lastKeepalive = now;
    }
    if (static_cast<uint32_t>(now - start) >= ui::UI_TIMEOUT_MS) {
      return UiResult::Timeout;
    }
    delay(kPollDelayMs);
  }
}

UiResult M5Ui::confirmRegistration(const std::string& rpId,
                                   const std::string& user) {
  return confirm("Register", rpId, user);
}

UiResult M5Ui::confirmAuthentication(const std::string& rpId,
                                     const std::string& user) {
  return confirm("Authenticate", rpId, user);
}

int M5Ui::selectAccount(const std::vector<std::string>& names) {
  if (!ready_ || names.empty() ||
      names.size() > static_cast<size_t>(INT_MAX)) {
    return kAccountRejected;
  }

  size_t index = 0;
  const uint32_t start = millis();
  uint32_t lastKeepalive = start;
  uint32_t lastShownSecond = 0;
  sendUpNeeded();

  enum class PressResult { None, Confirm, Changed };
  const auto applyButton = [&](int buttonIndex, bool clicked) {
    if (!clicked) {
      return PressResult::None;
    }
    switch (accountButton(buttonIndex)) {
      case AccountButton::Confirm:
        return PressResult::Confirm;
      case AccountButton::Next:
        index = (index + 1) % names.size();
        return PressResult::Changed;
      case AccountButton::Previous:
        index = (index + names.size() - 1) % names.size();
        return PressResult::Changed;
      default:
        return PressResult::None;
    }
  };

  for (;;) {
    const uint32_t now = millis();
    const uint32_t elapsed = static_cast<uint32_t>(now - start);
    if (elapsed >= ui::UI_TIMEOUT_MS) {
      return kAccountTimeout;
    }
    const uint32_t remainingSecond =
        (static_cast<uint32_t>(ui::UI_TIMEOUT_MS - elapsed) + 999u) / 1000u;

    M5.update();
    if (powerOffRequested()) {
      powerOff();
    }
    if (M5.BtnB.wasHold() || M5.BtnB.wasReleaseFor(kPowerOffHoldMs)) {
      return kAccountRejected;
    }
    // A confirms the highlighted account as on every other screen; B advances
    // and C steps back. C hold was already handled as power-off above.
    const PressResult confirmPress = applyButton(0, M5.BtnA.wasClicked());
    if (confirmPress == PressResult::Confirm) {
      return static_cast<int>(index);
    }
    bool changed = confirmPress == PressResult::Changed;
    changed = applyButton(1, M5.BtnB.wasClicked()) == PressResult::Changed || changed;
    changed = applyButton(2, M5.BtnC.wasClicked()) == PressResult::Changed || changed;
    if (changed || remainingSecond != lastShownSecond) {
      char footer[48];
      std::snprintf(footer, sizeof(footer), "A=OK B=Next C=Prev %lus",
                    static_cast<unsigned long>(remainingSecond));
      char heading[48];
      std::snprintf(heading, sizeof(heading), "Select account %u/%u",
                    static_cast<unsigned>(index + 1),
                    static_cast<unsigned>(names.size()));
      drawPrompt(heading, names[index], footer);
      lastShownSecond = remainingSecond;
    }

    if (static_cast<uint32_t>(now - lastKeepalive) >= kKeepaliveIntervalMs) {
      sendUpNeeded();
      lastKeepalive = now;
    }
    delay(kPollDelayMs);
  }
}

}  // namespace ui
