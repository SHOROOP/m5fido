#include "M5Ui.h"
#include "BootLogo.h"
#include "StatusFormat.h"

#include <climits>
#include <cstdio>
#include <utility>

#include <Arduino.h>
#include <M5Unified.h>

// The only firmware-side consumer of the BLE transport handle. Keep CTAP and
// dispatch out of the UI: it supplies KEEPALIVE transport and the host-cancel
// signal that closes a blocking prompt.
#include "../ble/FidoBle.h"
#include "../ble/FidoFraming.h"

namespace {

// FIDO clients expect periodic KEEPALIVEs while a prompt is pending. FidoBle
// emits PROCESSING (0x01) before dispatch, but loop() cannot run while a
// blocking UI waits for a button, so the UI sends UPNEEDED (0x02) itself.
constexpr uint32_t kKeepaliveIntervalMs = 100;
constexpr uint32_t kStatusRefreshIntervalMs = 100;
constexpr uint32_t kPollDelayMs = 10;
constexpr uint32_t kPowerOffHoldMs = 1000;
constexpr uint32_t kSettingsHoldMs = 1000;

constexpr uint32_t kBlack = 0x000000u;
constexpr uint32_t kWhite = 0xFFFFFFu;
constexpr uint32_t kDim = 0xAAAAAAu;
constexpr uint32_t kBlue = 0x66CCFFu;
constexpr uint32_t kGreen = 0x00FF00u;
constexpr uint32_t kRed = 0xFF5555u;

// On M5StickC Plus 2 M5Unified never feeds BtnC: the third (side) button is
// BtnPWR (GPIO 35 / PMIC key). All "C" gestures in the UI contract use it.
bool powerOffRequested() {
  return M5.BtnPWR.wasHold() || M5.BtnPWR.wasReleaseFor(kPowerOffHoldMs);
}

// The BLE callback records CTAP CANCEL and disconnects immediately. Consuming
// here lets a blocked prompt close without waiting for loop() to drain the
// request queue; the authenticator-side state is cleared by FidoBle.
bool hostCanceled() {
  fido_ble::FidoBle* ble = fido_ble::activeInstance();
  if (ble == nullptr || !ble->consumeCancelRequest()) {
    return false;
  }
  ble->sendKeepalive(fido_ble::kKeepaliveCancel);
  return true;
}

// Small hand-drawn glyphs: no font files or sprites, and both fit in the
// status bar on either display orientation.
void drawBleIcon(int x, int y, uint32_t color) {
  M5.Display.drawFastVLine(x + 2, y, 9, color);
  M5.Display.drawLine(x + 2, y + 1, x + 6, y + 3, color);
  M5.Display.drawLine(x + 6, y + 3, x + 2, y + 5, color);
  M5.Display.drawLine(x + 2, y + 5, x + 6, y + 7, color);
  M5.Display.drawLine(x + 6, y + 7, x + 2, y + 9, color);
}

int measureTextWidth(const std::string& part) {
  return M5.Display.textWidth(part.c_str());
}

void drawBatteryIcon(int x, int y, int level, uint32_t color) {
  M5.Display.drawRect(x, y, 14, 7, color);
  M5.Display.drawFastVLine(x + 15, y + 2, 3, color);
  if (level > 0) {
    int fill = (level * 10) / 100;
    if (fill < 1) {
      fill = 1;
    }
    M5.Display.fillRect(x + 2, y + 2, fill, 3, color);
  }
}

// M5GFX drawLine has no width argument; three offset passes give the mockup's
// 3 px outline for both the shield and the key.
void drawThickLine(int x0, int y0, int x1, int y1, uint32_t color) {
  for (int pass = -1; pass <= 1; ++pass) {
    M5.Display.drawLine(x0 + pass, y0 + pass, x1 + pass, y1 + pass, color);
  }
}

void drawBootLogo() {
  const ui::boot::Layout layout =
      ui::boot::layoutFor(M5.Display.width(), M5.Display.height());
  M5.Display.fillScreen(kBlack);

  for (int i = 0; i < 6; ++i) {
    const ui::boot::Point& from = layout.shield[i];
    const ui::boot::Point& to = layout.shield[(i + 1) % 6];
    drawThickLine(from.x, from.y, to.x, to.y, kBlue);
  }
  drawThickLine(layout.keyRoot.x, layout.keyRoot.y, layout.keyRoot.x,
                layout.keyTipY, kBlue);
  drawThickLine(layout.keyRoot.x, layout.keyToothY, layout.keyToothEndX,
                layout.keyToothY, kBlue);

  for (const ui::boot::Rect& ear : layout.ears) {
    M5.Display.fillRect(ear.x, ear.y, ear.width, ear.height, kWhite);
  }
  M5.Display.fillRect(layout.head.x, layout.head.y, layout.head.width,
                      layout.head.height, kWhite);
  for (const ui::boot::Rect& cheek : layout.cheeks) {
    M5.Display.fillRect(cheek.x, cheek.y, cheek.width, cheek.height, kWhite);
  }
  for (const ui::boot::Rect& eye : layout.eyes) {
    M5.Display.fillRect(eye.x, eye.y, eye.width, eye.height, kBlue);
  }
  // The nose is a black cutout inside the white head.
  M5.Display.fillRect(layout.nose.x, layout.nose.y, layout.nose.width,
                      layout.nose.height, kBlack);

  M5.Display.setTextSize(1);
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setCursor(
      layout.name.centerX - M5.Display.textWidth("m5fido") / 2, layout.name.y);
  M5.Display.print("m5fido");
  M5.Display.setTextColor(kGreen, kBlack);
  M5.Display.setCursor(
      layout.caption.centerX - M5.Display.textWidth("SECURE KEY") / 2,
      layout.caption.y);
  M5.Display.print("SECURE KEY");
}

}  // namespace

namespace ui {

M5Ui::M5Ui() : ready_(false) {}

void M5Ui::begin(settings::SettingsStore& settings,
                 settings::CredentialAccountManager& accounts) {
  ready_ = false;
  settings_ = &settings;
  menu_.attach(settings, accounts);
  // M5Unified's default master volume is 64, and its output scales with
  // volume squared; 255 is required for an audible piezo cue on this board.
  // A higher I2S sample rate moves the 1-bit delta-sigma noise above the
  // audible range, which removes the harsh hiss on this piezo buzzer.
  {
    auto spkConfig = M5.Speaker.config();
    spkConfig.sample_rate = 192000;
    M5.Speaker.config(spkConfig);
  }
  M5.Speaker.setVolume(255);
  playStartupCue();
  appliedOrientation_ = settings_->load();

  // M5Unified only registers the primary display when its init succeeds.
  if (M5.getDisplayCount() == 0) {
    Serial.println("FIDO: no M5 display detected");
    return;
  }

  // M5Unified boots this panel in portrait, so apply the saved rotation before
  // the first draw; geometry still comes from the live axes afterwards.
  M5.Display.setRotation(settings::rotationFor(appliedOrientation_));

  const int width = M5.Display.width();
  const int height = M5.Display.height();
  if (width <= 0 || height <= 0) {
    Serial.println("FIDO: display has invalid dimensions");
    return;
  }

  // The saved rotation is already applied, so the logo appears in the
  // orientation the owner chose; the first idle frame clears it afterwards.
  drawBootLogo();
  delay(1200);

  screen_ = Screen::Idle;
  lines_ = ui::idleBodyLines();
  footer_.clear();
  redraw();
  ready_ = true;
}

void M5Ui::poll() {
  if (powerOffRequested()) {
    powerOff();
  }
  const uint32_t now = millis();
  // Keep sampling the bar even in idle: after a response the host can drop the
  // BLE link later than the IdleGuard redraw, and no CTAP keepalive is running.
  if (ready_ &&
      ui::statusRefreshDue(now, lastChrome_, kStatusRefreshIntervalMs)) {
    refreshChrome();
    lastChrome_ = now;
  }

  const bool holdDetected =
      M5.BtnA.wasHold() || M5.BtnA.wasReleaseFor(kSettingsHoldMs);
  // An A hold that started on a CTAP screen stays suppressed until A is fully
  // released and its hold event has passed; otherwise the release after the
  // prompt would look like a fresh idle gesture.
  if (settingsHoldBlocked_) {
    if (!M5.BtnA.isPressed() && !holdDetected) {
      settingsHoldBlocked_ = false;
    }
    return;
  }
  if (!ui::settingsHoldAllowed(
          ready_ && screen_ == Screen::Idle,
          settings_ != nullptr && settings_->enabled(), menu_.active(),
          settingsHoldBlocked_, holdDetected)) {
    return;
  }
  menu_.open();
  if (!menu_.active()) {
    return;
  }
  screen_ = Screen::Menu;
  appliedOrientation_ = menu_.view().orientation;
  redraw();
  runSettings();
}

void M5Ui::runSettings() {
  settingsLoopActive_ = true;
  const auto viewChanged = [](const settings::MenuView& a,
                              const settings::MenuView& b) {
    return a.title != b.title || a.items != b.items ||
           a.selected != b.selected || a.windowStart != b.windowStart ||
           a.moreAbove != b.moreAbove || a.moreBelow != b.moreBelow ||
           a.footer != b.footer || a.notice != b.notice;
  };

  settings::MenuView shown = menu_.view();
  uint32_t lastChrome = millis();
  for (;;) {
    M5.update();
    if (powerOffRequested()) {
      powerOff();
    }
    // main() is blocked inside this loop, so keep draining CTAP requests here.
    fido_ble::FidoBle* ble = fido_ble::activeInstance();
    if (ble != nullptr) {
      ble->loop();
      (void)ble->consumeCancelRequest();
    }
    if (!menu_.active() || screen_ != Screen::Menu) {
      break;
    }

    if (M5.BtnPWR.wasClicked()) {
      menu_.previous();
    }
    if (M5.BtnB.wasClicked()) {
      menu_.next();
    }
    if (M5.BtnA.wasClicked()) {
      menu_.activate();
    }
    menu_.tick(millis());

    const settings::MenuView view = menu_.view();
    if (!menu_.active() || screen_ != Screen::Menu) {
      break;
    }
    if (view.orientation != appliedOrientation_) {
      appliedOrientation_ = view.orientation;
      M5.Display.setRotation(settings::rotationFor(appliedOrientation_));
      redraw();
      shown = settings::MenuView{};
    }
    if (viewChanged(view, shown)) {
      drawMenu(view);
      shown = view;
    }

    const uint32_t now = millis();
    if (static_cast<uint32_t>(now - lastChrome) >= kKeepaliveIntervalMs) {
      refreshChrome();
      lastChrome = now;
    }
    delay(kPollDelayMs);
  }
  menu_.close();
  settingsLoopActive_ = false;
  if (screen_ == Screen::Menu) {
    showIdle();
  }
}

void M5Ui::drawMenu(const settings::MenuView& view) {
  const int height = M5.Display.height();
  const ui::StatusCardRect rect =
      ui::statusCardRect(M5.Display.width(), height);
  M5.Display.drawRect(rect.x, rect.y, rect.width, rect.height, kDim);
  // runSettings() repaints this card in place instead of clearing the screen,
  // so every draw must erase the previous selection highlight first.
  M5.Display.fillRect(rect.x + 1, rect.y + 1, rect.width - 2, rect.height - 2,
                      kBlack);

  const int textX = rect.x + 4;
  int maxWidth = M5.Display.width() - textX - 10;
  if (maxWidth < 1) {
    maxWidth = 1;
  }
  int lineHeight = M5.Display.fontHeight();
  if (lineHeight < 1) {
    lineHeight = 1;
  }
  int maxLines = (rect.height - 10) / lineHeight;
  if (maxLines < 1) {
    maxLines = 1;
  }

  std::vector<std::string> rows;
  rows.push_back(ui::clipLineToWidth(view.title, maxWidth, measureTextWidth));
  int selectedRow = -1;
  for (size_t i = 0; i < view.items.size(); ++i) {
    rows.push_back(
        ui::clipLineToWidth(view.items[i], maxWidth, measureTextWidth));
    if (i == view.selected) {
      selectedRow = static_cast<int>(rows.size()) - 1;
    }
  }
  if (!view.notice.empty()) {
    rows.push_back(ui::clipLineToWidth(view.notice, maxWidth, measureTextWidth));
  }
  const std::vector<std::string> fitted =
      ui::fitCardLines(rows, maxLines, maxWidth, measureTextWidth);

  int y = rect.y + 3;
  for (size_t i = 0; i < fitted.size(); ++i) {
    const bool selected = static_cast<int>(i) == selectedRow;
    if (selected) {
      M5.Display.fillRect(rect.x + 1, y - 1, rect.width - 2, lineHeight + 1,
                          kBlue);
    }
    M5.Display.setTextColor(selected ? kBlack : kWhite,
                            selected ? kBlue : kBlack);
    M5.Display.setCursor(textX, y);
    M5.Display.print(fitted[i].c_str());
    y += lineHeight;
  }
  drawFooter(view.footer.c_str());
  const std::string markers = ui::scrollMarkers(view.moreAbove, view.moreBelow);
  if (!markers.empty()) {
    M5.Display.setTextColor(kWhite, kBlack);
    M5.Display.setTextSize(1);
    const ui::ScrollMarkerPlacement placement = ui::scrollMarkerPlacement(
        M5.Display.width(), M5.Display.height(), markers, measureTextWidth);
    M5.Display.setCursor(placement.x, placement.y);
    M5.Display.print(markers.c_str());
  }
}

void M5Ui::sendUpNeeded() const {
  fido_ble::FidoBle* ble = fido_ble::activeInstance();
  if (ble != nullptr) {
    ble->sendKeepalive(fido_ble::kKeepaliveUpNeeded);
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

void M5Ui::drawWrapped(const std::string& text, int x) {
  int maxWidth = M5.Display.width() - x - 10;
  if (maxWidth < 1) {
    maxWidth = 1;
  }
  const std::vector<std::string> lines =
      ui::wrapTextByWidth(text, maxWidth, measureTextWidth);
  for (size_t i = 0; i < lines.size(); ++i) {
    M5.Display.setCursor(x, M5.Display.getCursorY());
    M5.Display.print(lines[i].c_str());
    M5.Display.println();
  }
}

void M5Ui::drawStatusBar() {
  const int width = M5.Display.width();
  const ui::StatusBarRect rect = ui::statusBarRect(width);
  M5.Display.fillRect(rect.x, rect.y, rect.width, rect.height, kBlack);
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setTextSize(1);
  M5.Display.drawFastHLine(rect.x, rect.y + rect.height, rect.width, kDim);

  drawBleIcon(4, 4, bleConnected_ ? kBlue : kDim);
  M5.Display.setCursor(14, 4);
  M5.Display.print(ui::bleStateLabel(bleConnected_));

  const uint32_t color =
      batteryFilter_.shown < 0 || batteryFilter_.shown > 100
          ? kDim
          : (ui::batteryLevelIsLow(batteryFilter_.shown) ? kRed : kGreen);
  const int batteryX = width - 42;
  drawBatteryIcon(batteryX, 4, batteryFilter_.shown, color);
  M5.Display.setCursor(batteryX + 16, 4);
  M5.Display.print(ui::formatBatteryPercent(batteryFilter_.shown).c_str());
}

void M5Ui::drawChrome() {
  M5.Display.fillScreen(kBlack);
  drawStatusBar();
}

void M5Ui::drawFooter(const char* footer) {
  const int height = M5.Display.height();
  const ui::FooterRect rect = ui::footerRect(M5.Display.width(), height);
  M5.Display.fillRect(rect.x, rect.y, rect.width, rect.height, kBlack);
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setTextSize(1);

  if (footer != nullptr && footer[0] != '\0') {
    M5.Display.setCursor(4, height - 16);
    M5.Display.print(footer);
  }
  M5.Display.setCursor(4, height - 8);
  M5.Display.print("C hold=Power off");
}

void M5Ui::drawCard(const char* badge, const std::vector<std::string>& lines,
                    const char* footer) {
  const int height = M5.Display.height();
  const ui::StatusCardRect rect =
      ui::statusCardRect(M5.Display.width(), height);
  M5.Display.drawRect(rect.x, rect.y, rect.width, rect.height, kDim);

  const int textX = rect.x + 4;
  int maxWidth = M5.Display.width() - textX - 10;
  if (maxWidth < 1) {
    maxWidth = 1;
  }
  int lineHeight = M5.Display.fontHeight();
  if (lineHeight < 1) {
    lineHeight = 1;
  }
  int maxLines = (rect.height - 10) / lineHeight;
  if (maxLines < 1) {
    maxLines = 1;
  }

  std::vector<std::string> cardLines;
  const auto addBlock = [&](const std::string& block) {
    const std::vector<std::string> wrapped =
        ui::wrapTextByWidth(block, maxWidth, measureTextWidth);
    cardLines.insert(cardLines.end(), wrapped.begin(), wrapped.end());
    cardLines.push_back("");
  };
  addBlock(badge);
  for (size_t i = 0; i < lines.size(); ++i) {
    addBlock(lines[i]);
  }
  if (!cardLines.empty() && cardLines.back().empty()) {
    cardLines.pop_back();
  }

  const std::vector<std::string> fitted =
      ui::fitCardLines(cardLines, maxLines, maxWidth, measureTextWidth);
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setCursor(textX, rect.y + 3);
  for (size_t i = 0; i < fitted.size(); ++i) {
    M5.Display.setCursor(textX, M5.Display.getCursorY());
    M5.Display.print(fitted[i].c_str());
    M5.Display.println();
  }

  drawFooter(footer);
}

void M5Ui::drawScreen() {
  drawChrome();
  M5.Display.setTextColor(kWhite, kBlack);
  M5.Display.setTextSize(1);

  if (screen_ == Screen::Idle) {
    M5.Display.setCursor(4, ui::kStatusBarHeight + 6);
    if (!lines_.empty()) {
      drawWrapped(lines_[0], 4);
    }
    const std::vector<std::string> footerLines = ui::idleFooterLines();
    const int height = M5.Display.height();
    if (footerLines.size() > 0) {
      M5.Display.setCursor(4, height - 16);
      M5.Display.print(footerLines[0].c_str());
    }
    if (footerLines.size() > 1) {
      M5.Display.setCursor(4, height - 8);
      M5.Display.print(footerLines[1].c_str());
    }
    return;
  }

  if (screen_ == Screen::Menu) {
    drawMenu(menu_.view());
    return;
  }

  drawCard(badge_.c_str(), lines_, footer_.c_str());
}

void M5Ui::syncChrome() {
  (void)ui::batteryFilterUpdate(
      batteryFilter_, static_cast<int>(M5.Power.getBatteryLevel()));
  const fido_ble::FidoBle* ble = fido_ble::activeInstance();
  bleConnected_ = ble != nullptr && ble->connected();
}

void M5Ui::redraw() {
  syncChrome();
  drawScreen();
}

void M5Ui::refreshChrome() {
  const fido_ble::FidoBle* ble = fido_ble::activeInstance();
  const bool connected = ble != nullptr && ble->connected();
  // BLE is a clean stack flag: repaint the bar within one poll of a
  // connect/disconnect. The battery percent passes the hysteresis filter.
  const bool bleChanged = connected != bleConnected_;
  const bool batteryChanged = ui::batteryFilterUpdate(
      batteryFilter_, static_cast<int>(M5.Power.getBatteryLevel()));
  if (bleChanged || batteryChanged) {
    bleConnected_ = connected;
    drawStatusBar();
  }
}

void M5Ui::playStartupCue() {
  if (settings_ == nullptr || !settings_->soundEnabled()) {
    return;
  }
  // One steady tone: switching frequency mid-cue sounded harsh on the piezo.
  // Speaker failures are best effort: they never block startup or a ceremony.
  M5.Speaker.tone(1600, 180);
}

void M5Ui::playPromptCue() {
  if (settings_ == nullptr || !settings_->soundEnabled() ||
      !promptCueGate_.claim()) {
    return;
  }
  M5.Speaker.tone(1200, 150);
}

void M5Ui::resetPromptCue() { promptCueGate_.reset(); }

void M5Ui::showIdle() {
  if (!ready_) {
    return;
  }
  resetPromptCue();
  if (settingsLoopActive_ && menu_.active()) {
    screen_ = Screen::Menu;
    redraw();
    return;
  }
  menu_.close();
  screen_ = Screen::Idle;
  lines_ = ui::idleBodyLines();
  footer_ = "C hold=Power off";
  redraw();
}

void M5Ui::showPairingPasskey(uint32_t passkey) {
  if (!ready_) {
    return;
  }
  menu_.close();
  resetPromptCue();
  settingsHoldBlocked_ = true;
  screen_ = Screen::Pairing;
  badge_ = "Pairing";
  lines_ = {"PIN: " + ui::formatPairingPasskey(passkey)};
  footer_ = "Enter on host";
  redraw();
}

void M5Ui::clearPairingPasskey() {
  if (!ready_ || screen_ != Screen::Pairing) {
    return;
  }
  showIdle();
}

void M5Ui::showStatus(const std::string& text) {
  if (!ready_) {
    // Do not echo arbitrary status text (or anything derived from secrets) to
    // Serial; the reject-only fallback in main.cpp handles logging.
    Serial.println("FIDO: display unavailable; status screen suppressed");
    return;
  }
  menu_.close();
  resetPromptCue();
  settingsHoldBlocked_ = true;
  screen_ = Screen::Status;
  badge_ = "Status";
  lines_ = {text};
  // drawCard() already prints the power-off hint as its second footer line.
  footer_.clear();
  redraw();
}

ui::UiResult M5Ui::confirm(const char* title, const std::string& rpId,
                           const std::string& user) {
  if (!ready_) {
    Serial.println("FIDO: display unavailable; rejecting confirmation");
    return UiResult::Rejected;
  }
  menu_.close();
  settingsHoldBlocked_ = true;
  screen_ = Screen::Prompt;
  badge_ = title;
  lines_ = {rpId, std::string("User: ") + user};
  footer_ = "A=Confirm  B=Reject";
  redraw();
  playPromptCue();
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
    if (hostCanceled()) {
      return UiResult::Canceled;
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
      refreshChrome();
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
  return confirm(registrationBadge(rpId), rpId, user);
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
  menu_.close();
  settingsHoldBlocked_ = true;

  size_t index = 0;
  const uint32_t start = millis();
  uint32_t lastKeepalive = start;
  uint32_t lastShownSecond = (ui::UI_TIMEOUT_MS + 999u) / 1000u;
  char initialFooter[48];
  std::snprintf(initialFooter, sizeof(initialFooter),
                "A=OK B=Next C=Prev %lus",
                static_cast<unsigned long>(lastShownSecond));
  screen_ = Screen::Prompt;
  badge_ = "Select account 1/" + std::to_string(names.size());
  lines_ = {names[0]};
  footer_ = initialFooter;
  redraw();
  playPromptCue();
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
    if (hostCanceled()) {
      return kAccountCanceled;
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
    changed = applyButton(2, M5.BtnPWR.wasClicked()) == PressResult::Changed || changed;
    char footer[48];
    std::snprintf(footer, sizeof(footer), "A=OK B=Next C=Prev %lus",
                  static_cast<unsigned long>(remainingSecond));
    if (changed) {
      char heading[48];
      std::snprintf(heading, sizeof(heading), "Select account %u/%u",
                    static_cast<unsigned>(index + 1),
                    static_cast<unsigned>(names.size()));
      badge_ = heading;
      lines_ = {names[index]};
      footer_ = footer;
      redraw();
      lastShownSecond = remainingSecond;
    } else if (remainingSecond != lastShownSecond) {
      // Only the seconds changed: repaint the footer strip instead of blanking
      // the whole card once per second.
      footer_ = footer;
      drawFooter(footer_.c_str());
      lastShownSecond = remainingSecond;
    }

    if (static_cast<uint32_t>(now - lastKeepalive) >= kKeepaliveIntervalMs) {
      sendUpNeeded();
      refreshChrome();
      lastKeepalive = now;
    }
    delay(kPollDelayMs);
  }
}

}  // namespace ui
