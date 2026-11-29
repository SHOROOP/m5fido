# Дизайн: CI сборки и релиза по тегу

## Намерение

При публикации нового тега `v*` GitHub Actions должен собрать бинарник прошивки
M5StickC Plus 2 и опубликовать его в GitHub Release вместе с ченджлогом. Цель —
чтобы у каждого тега был готовый файл для заливки и понятный список изменений,
без ручных действий в GitHub.

## Goals

- Триггер только на `push` тега, совпадающего с `v*`.
- До публикации проходят нативные тесты и сборка окружения `m5stack-stickc-plus2`.
- Ассет релиза — `firmware.bin` под именем `m5stick-fido-<tag>.bin`.
- Ченджлог — список коммитов между предыдущим тегом и текущим.
- Авторизация только через встроенный `GITHUB_TOKEN` (`permissions: contents: write`).

## Non-goals

- Сборка `selftest` и заливка на железо в CI.
- Автоматическое повышение версии, создание тега, draft/prerelease-логика.
- Ченджлог из PR (репозиторий коммитит прямо в `main`).
- Изменение `platformio.ini` или исходного кода прошивки.

## Ограничения

- Один workflow на `ubuntu-latest`; PlatformIO ставится через `setup-python` +
  `pip install platformio`. На Linux нативные тесты не требуют MinGW-w64.
- `actions/checkout` с `fetch-depth: 0`: без полной истории нельзя найти
  предыдущий тег и построить ченджлог.
- Версии действий должны работать на Node 24: GitHub удалил Node 20 с раннеров
  23.09.2026, поэтому прежние мажоры checkout, setup-python и
  action-gh-release непригодны.
- Для первого тега предыдущего тега нет — ченджлогом становится весь список
  коммитов от корня репозитория.

## Рассмотренные подходы

1. **Один workflow, ченджлог из `git log` (выбран).** Checkout → PlatformIO →
   native-тесты → сборка → генерация текста коммитов → `softprops/action-gh-release@v3`
   с `body_path` и `files`. Детерминированный ченджлог без PR, минимальная
   инфраструктура, флаг публикации при красных тестах. Минус: список коммитов,
   а не сгруппированные PR-заметки.
2. **Тот же workflow с `generate_release_notes: true`.** Меньше YAML, но при
   прямых коммитах в `main` авто-заметки могут быть пустыми, а для первого тега
   не с чем сравнивать.
3. **Два job-а: `verify` и `release`.** Проверяет и `selftest` тоже, но добавляет
   job и время ради сценария, который пока не нужен.

Выбран вариант 1: он закрывает оба требования и не добавляет лишних частей.

## Как это делается

Файл: `.github/workflows/release.yml`, единственный job `release` на `ubuntu-latest`.

1. `on.push.tags: ['v*']`.
2. `actions/checkout@v7` с `fetch-depth: 0`.
3. `actions/setup-python@v7`, `python-version: '3.x'`, затем
   `python -m pip install platformio`.
4. `python -m platformio test -e native`.
5. `python -m platformio run -e m5stack-stickc-plus2`.
6. Подготовка ченджлога: предыдущий тег через
   `git describe --tags --abbrev=0 HEAD^`, при отсутствии — корневой коммит;
   `git log --pretty=format:'- %h %s' <prev>..HEAD > release-notes.md`;
   вместо пустого списка — `"Initial release"`.
7. Переименовать ассет:
   `cp .pio/build/m5stack-stickc-plus2/firmware.bin m5stick-fido-${GITHUB_REF_NAME}.bin`.
8. `softprops/action-gh-release@v3`: `body_path: release-notes.md`,
   `files: m5stick-fido-*.bin`, `fail_on_unmatched_files: true`; на уровне job-а
   `permissions: contents: write`.

## Осталось исполнителю

- Написать workflow по шагам выше и проверить синтаксис YAML локально.
- Локально подтвердить команды шагов 4–7 на текущем дереве (тесты и сборка уже
  зелёные); публикацию релиза локально проверить нельзя — для этого нужен
  реальный тег и push в GitHub.
- Не создавать тег и не пушить без отдельной просьбы.
