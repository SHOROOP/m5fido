# M5StickC Plus 2 — FIDO2 BLE authenticator

Прошивка FIDO2/CTAP2 аутентификатора для M5StickC Plus 2 с транспортом BLE.

## Честное предупреждение

Это **не YubiKey**. У ESP32 нет сертифицированного аппаратного защищённого элемента:
приватные ключи хранятся в обычной flash-памяти микроконтроллера и могут быть
извлечены при физическом доступе к устройству. BLE-транспорт также не является
сертифицированным FIDO-транспортом. Используйте проект как учебный/экспериментальный,
а не как замену аппаратному ключу безопасности.

## Возможности

_(раздел будет дополнен)_

## Требования

- PlatformIO Core
- Python 3
- Для native-тестов на Windows — MinGW-w64 (`gcc`/`g++` в `PATH`)

## Сборка и прошивка

```bash
pio run -e m5stack-stickc-plus2
pio run -e m5stack-stickc-plus2 -t upload
```

## Тесты

```bash
pio test -e native -v
```

## Self-test

```bash
pio run -e selftest -t upload
pio device monitor -b 115200
```

В self-test прошивке в Serial выводится `SELFTEST PLACEHOLDER`, приложение не
запускается.

## Структура проекта

_(раздел будет дополнен)_

## Ограничения

_(раздел будет дополнен)_
