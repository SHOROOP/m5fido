#pragma once

#include <cstddef>
#include <cstdint>

namespace ui {

// One full period of a 50%-duty square wave. M5Unified sets the sample rate
// from frequency * array_len, so this table reproduces the requested pitch;
// using the full 0..255 range keeps the piezo buzzer as loud as possible.
// M5Unified centers unsigned 8-bit samples internally, so no DC bias is needed.
inline constexpr uint8_t kCueWaveform[] = {0, 0, 0, 0, 255, 255, 255, 255};
inline constexpr size_t kCueWaveformLength = sizeof(kCueWaveform);

}  // namespace ui
