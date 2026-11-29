# Tag Release CI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** При пуше тега `v*` GitHub Actions собирает `firmware.bin` и публикует его в GitHub Release с ченджлогом из коммитов.

**Architecture:** Один workflow на `ubuntu-latest` с последовательными шагами: checkout с полной историей → PlatformIO → native-тесты → сборка прошивки → генерация ченджлога → публикация релиза через `softprops/action-gh-release@v2`. Никаких изменений в коде прошивки или `platformio.ini`.

**Tech Stack:** GitHub Actions, Ubuntu runner, Python 3.x, PlatformIO 6.x, `softprops/action-gh-release@v2`, bash inside `run:`.

**Spec:** `docs/superpowers/specs/2026-11-29-tag-release-ci-design.md`

## Global Constraints

- Триггер только `on.push.tags: ['v*']`; path-фильтры для тегов GitHub не применяет.
- Checkout с `fetch-depth: 0` — без полной истории нельзя найти предыдущий тег.
- Разрешение только `permissions: contents: write`, встроенный `GITHUB_TOKEN`.
- Ассет релиза: `m5stick-fido-<tag>.bin` из `.pio/build/m5stack-stickc-plus2/firmware.bin`.
- Ченджлог: коммиты между предыдущим тегом и текущим; для первого тега — от корня репозитория; пустой список заменяется на `Initial release`.
- Не создавать тег и не пушить без отдельной просьбы; не менять исходники прошивки и `platformio.ini`.

## Review Focus

- Тег, не совпадающий с `v*`: workflow не должен запускаться — проверка шага 2 на точную строку `tags: ['v*']`.
- Падение native-тестов: релиз не должен публиковаться — проверка шага 2 на порядок шагов (тесты до публикации).
- Первый тег, предыдущего нет: ченджлог не должен быть пустым — локальная проверка шага 3 на путь без тегов.
- Повторный тег на том же коммите: предыдущий тег не должен совпадать с текущим — локальная проверка шага 4 с двумя временными тегами.
- Отсутствие `firmware.bin`: релиз не должен публиковаться пустым — проверка шага 2 на `fail_on_unmatched_files: true`.

---

### Task 1: Workflow публикации релиза

**Files:**
- Create: `.github/workflows/release.yml`
- Test: локальные проверки шагов 2–4 (без создания внешнего релиза)

**Interfaces:**
- Consumes: `python -m platformio test -e native`, `python -m platformio run -e m5stack-stickc-plus2`, артефакт `.pio/build/m5stack-stickc-plus2/firmware.bin`, `GITHUB_REF_NAME`.
- Produces: workflow, публикующий ассет `m5stick-fido-<tag>.bin` с `body_path: release-notes.md`.

- [ ] **Step 1: Создать `.github/workflows/release.yml`**

Записать целиком:

```yaml
name: Build and publish firmware

on:
  push:
    tags:
      - 'v*'

jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - name: Checkout
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.x'

      - name: Install PlatformIO
        run: python -m pip install platformio

      - name: Run native tests
        run: python -m platformio test -e native

      - name: Build firmware
        run: python -m platformio run -e m5stack-stickc-plus2

      - name: Generate changelog
        run: |
          previous=$(git describe --tags --abbrev=0 HEAD^ 2>/dev/null || true)
          if [ -z "$previous" ]; then
            previous=$(git rev-list --max-parents=0 HEAD)
          fi
          notes=$(git log --pretty=format:'- %h %s' "$previous..HEAD")
          if [ -z "$notes" ]; then
            notes='Initial release'
          fi
          printf '%s\n' "$notes" > release-notes.md

      - name: Name asset
        run: cp .pio/build/m5stack-stickc-plus2/firmware.bin "m5stick-fido-${GITHUB_REF_NAME}.bin"

      - name: Publish release
        uses: softprops/action-gh-release@v2
        with:
          body_path: release-notes.md
          files: m5stick-fido-*.bin
          fail_on_unmatched_files: true
```

- [ ] **Step 2: Проверить структуру и синтаксис workflow**

Run:

```powershell
python -c "import yaml" 2>$null
if ($LASTEXITCODE -ne 0) { python -m pip install --user pyyaml }
python -c "import yaml,pathlib; yaml.safe_load(pathlib.Path('.github/workflows/release.yml').read_text(encoding='utf-8'))"
Select-String -LiteralPath '.github/workflows/release.yml' -Pattern "tags:", "- 'v\*'", 'fetch-depth: 0', 'contents: write', 'platformio test -e native', 'platformio run -e m5stack-stickc-plus2'
```

Expected: парсинг без исключения; `tags:` содержит только `'v*'`; все пять строк найдены; шаг `Run native tests` расположен выше шага `Publish release`.

- [ ] **Step 3: Проверить ченджлог для первого тега (нет предыдущего тега)**

Run:

```powershell
$notes = git log --pretty=format:'- %h %s' "$((git rev-list --max-parents=0 HEAD))..HEAD"
if ([string]::IsNullOrWhiteSpace($notes)) { throw 'changelog empty' }
Write-Output ($notes -split "`n" | Select-Object -First 3)
```

Expected: непустой список строк вида `- <hash> <subject>`, первые строки соответствуют последним коммитам `main`.

- [ ] **Step 4: Проверить разрешение предыдущего тега и cleanup**

Run:

```powershell
git tag -f v0.0.0-check-prev HEAD~1 | Out-Null
git tag -f v0.0.0-check HEAD | Out-Null
try {
  $previous = git describe --tags --abbrev=0 HEAD^ 2>$null
  if ($previous -ne 'v0.0.0-check-prev') { throw "wrong previous tag: $previous" }
  $notes = git log --pretty=format:'- %h %s' "$previous..HEAD"
  if ([string]::IsNullOrWhiteSpace($notes)) { throw 'changelog empty' }
  Write-Output $notes
} finally {
  git tag -d v0.0.0-check | Out-Null
  git tag -d v0.0.0-check-prev | Out-Null
}
git tag --list
```

Expected: `$previous` равен `v0.0.0-check-prev`, ченджлог содержит только коммит `19995d9`; после `finally` список тегов пуст.

- [ ] **Step 5: Проверить команды сборки локально**

Run:

```powershell
$env:PATH = 'D:\Tools\mingw64\bin;' + $env:PATH
python -m platformio test -e native
python -m platformio run -e m5stack-stickc-plus2
```

Expected: `143 test cases: 143 succeeded`, сборка `SUCCESS`, файл `.pio/build/m5stack-stickc-plus2/firmware.bin` существует.

- [ ] **Step 6: Зафиксировать рабочее дерево**

Run: `git add .github/workflows/release.yml docs/superpowers/specs/2026-11-29-tag-release-ci-design.md docs/superpowers/plans/2026-11-29-tag-release-ci.md; git commit -m "ci: build and publish firmware on version tags"`

Expected: коммит создан; `git status --short` показывает только прежние untracked-доки. Не пушить и не создавать тег без отдельной просьбы.

---
