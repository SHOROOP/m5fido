#pragma once

namespace ui {
namespace boot {

struct Point {
  int x;
  int y;
};

struct Rect {
  int x;
  int y;
  int width;
  int height;
};

struct TextAnchor {
  int centerX;
  int y;
};

struct Layout {
  Point shield[6];
  Rect shieldBox;
  Rect ears[2];
  Rect head;
  Rect cheeks[2];
  Rect eyes[2];
  Rect nose;
  Rect dogBox;
  Point keyRoot;
  int keyTipY;
  int keyToothY;
  int keyToothEndX;
  TextAnchor name;
  TextAnchor caption;
};

// Coordinates come from the approved mockup in docs/mockups. Only the axes
// decide the layout: both landscape rotations report width > height.
inline Layout landscapeLayout() {
  return {
      {{86, 12}, {139, 28}, {134, 78}, {86, 104}, {38, 78}, {33, 28}},
      {33, 12, 106, 92},
      {{58, 28, 12, 12}, {102, 28, 12, 12}},
      {58, 40, 56, 36},
      {{46, 52, 12, 24}, {114, 52, 12, 24}},
      {{66, 48, 8, 8}, {98, 48, 8, 8}},
      {78, 62, 16, 8},
      {46, 28, 80, 48},
      {86, 104},
      119,
      112,
      96,
      {188, 74},
      {188, 90},
  };
}

inline Layout portraitLayout() {
  return {
      {{67, 28}, {119, 44}, {115, 100}, {67, 126}, {19, 100}, {15, 44}},
      {15, 28, 104, 98},
      {{39, 47, 12, 12}, {83, 47, 12, 12}},
      {39, 59, 56, 36},
      {{27, 71, 12, 24}, {95, 71, 12, 24}},
      {{47, 67, 8, 8}, {79, 67, 8, 8}},
      {59, 81, 16, 8},
      {27, 47, 80, 48},
      {67, 126},
      146,
      138,
      77,
      {67, 180},
      {67, 198},
  };
}

inline Layout layoutFor(int displayWidth, int displayHeight) {
  return displayWidth > displayHeight ? landscapeLayout() : portraitLayout();
}

}  // namespace boot
}  // namespace ui
