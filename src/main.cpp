#include <Arduino.h>
#include <M5Unified.h>

void setup() {
  M5.begin();

  // Hold the power rail on so the device stays alive on battery.
  pinMode(4, OUTPUT);
  digitalWrite(4, HIGH);

  Serial.begin(115200);

#ifdef FIDO_SELFTEST
  Serial.println("SELFTEST PLACEHOLDER");
#endif
}

void loop() {
  M5.update();
}
