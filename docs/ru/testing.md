# Тестирование 32.0.6: изолированная среда

CI 32.0.5: Linux/macOS — 4 успешных задания; Windows 3.10 — 407 passed, 6 разрешённых пропусков, затем ошибка CLI CP1252; Windows 3.13 — 406 passed, 1 DDR HTTP/2 failure, 6 разрешённых пропусков. Кандидат 32.0.6 исправляет CLI, устраняет возможную гонку закрытия тестового TLS и добавляет 6 регрессий (минимум 419). Повторный CI необходим.

Кандидат 32.0.5 исправляет ошибки чтения UTF-8 в Windows-тестах и требует подтверждения OpenSSL 3 перед запуском pytest. CI 32.0.4: Windows 3.10 — 396 passed, 8 failed, 9 skipped; Windows 3.13 — 397 passed, 7 failed, 9 skipped. Причина сбоя DDR HTTP/2 ещё не подтверждена; вывод результата добавлен к assertion.

В 32.0.4 браузерные ожидания используют locator assertions без строкового eval; политика CSP не ослаблена. В одноразовом Docker-контейнере отключён постоянный кеш pytest, отчёты JUnit сохранены. Контрольный прогон 32.0.3: 410 успешных, 1 ошибка CSP в тесте, 0 пропусков; новый строгий порог — 413 тестов.

В исправленной сборке 32.0.4 системная библиотека `libatomic1` устанавливается в тестовый образ и образ раннера до запуска Playwright. При ошибке `libatomic.so.1` обновите исходники и повторите `test.ps1 -Docker`; менять Windows или рабочий раннер ZEON не нужно. Установка Python-зависимостей вынесена в отдельный слой; `python -m playwright --version` проверяет запуск встроенного Node.js до установки Chromium. Это проверка драйвера, а не прохождения браузерных тестов.

## Локально

После обновления из ZIP выполните `uv lock` (сеть нужна только для разрешения/получения зависимостей). Сохраните `uv.lock` в Git. Не меняйте рабочий `.venv` ради тестов.

```powershell
.\test.ps1 -Quick
.\test.ps1 -Docker
.\test.ps1 -Full
.\test.ps1 -Clean
```

Linux/macOS: `bash test.sh quick|docker|full|clean` (выберите одно слово). Quick выполняет все найденные тесты, но допускает пропуски и не является сертификацией. Full использует отдельный `.venv-test`, скачивает Chromium в `.tools/test-browsers`; необходим OpenSSL 3 в PATH или `.tools/openssl/bin`, а на Linux также BusyBox, jq, curl, sh, timeout и библиотеки браузера. На macOS нужен jq. Не устанавливайте ничего глобально на рабочей Windows ради Full: используйте Docker и облачный CI. Clean удаляет только `.venv-test` и `.tools/test-browsers`, оставляет отчёты и рабочие данные. Python 3.13 и зависимости могут загружаться в пользовательский кеш uv. Не выполняйте Clean одновременно с тестами.

Docker строит отдельный Linux-образ из снимка файлов, перечисленных в `test-source-files.txt`, и текущего `uv.lock`. При добавлении исходников обновляйте манифест (не добавляйте lock, он копируется отдельно). Локальные конфиги, секреты, базы, рабочая `.venv` не копируются; переменные `DNS_CHECKER_*` не наследуются локальным тестовым процессом. Это не песочница для недоверенного Python-кода. Контейнер работает без root, без внешней сети в момент тестов, с loopback, без bind mounts, без Docker socket, 4 CPU / 4 GiB, 512 MiB shm, без дополнительных capabilities. Он удаляется после тестов, образ остаётся для повторного использования. Сборка скачивает зависимости и браузер. JUnit сохраняется в `.test-results/<id>/junit.xml`, если тестирование дошло до записи отчёта. Linux-контейнер не заменяет нативный Windows.

## GitHub Actions

`ci.yml` запускает hosted Linux, Windows, macOS × Python 3.10/3.13, требует существующий актуальный `uv.lock`, OpenSSL 3, установку браузера и полное выполнение обязательных проверок. Linux требует 0 пропусков. Windows может пропустить только шесть POSIX/Linux проверок, macOS — только три Linux/BusyBox. Пропуски не считаются успешными. Сохраняются JUnit, после успешной матрицы на main автоматически собираются переносимые PyInstaller-артефакты (не публикуются релизы/теги). Дополнительно на Linux проверяется тестовый Docker-образ. Не публикуйте тег, пока матрица и ручная проверка полноэкранного интерфейса на Windows не прошли. Зависимости ОС и базовые Docker-образы пока не закреплены полными digest; uv.lock фиксирует Python-зависимости, но это ещё не полностью побитово воспроизводимая сборка.

## Собственный раннер

**Не подключайте постоянный self-hosted runner к публичному репозиторию.** Даже условие `if:` в нашем workflow не является границей безопасности для чужих workflow. Остановите `docker compose -p dns-checker-ci stop` и удалите регистрацию в публичном репозитории Settings → Actions → Runners; ZEON не трогайте. Если DNS Checker остаётся публичным, используйте только hosted CI. Для собственного раннера сделайте доверенный приватный репозиторий (или смените видимость, если это допустимо). Перерегистрируйте отдельный раннер именно в приватном репозитории; не используйте том с регистрацией другого репозитория. Для новой регистрации удобно выбрать новое имя Compose-проекта и отдельный том; не копируйте credentials. В приватном репозитории используйте только доверенных участников и ветку main, создайте Actions variable `ENABLE_PRIVATE_RUNNER=1`, label `dns-checker`.

Образ `Dockerfile.runner` добавляет uv, BusyBox и зависимости Chromium в системные каталоги контейнера, не затрагивает том `/home/runner`. Сборка требует Ubuntu 24.04 в базовом образе. Используйте digest существующего образа runner, не `latest`. Пример (PowerShell, из корня DNS Checker):

```powershell
$img = docker inspect dns-checker-ci-runner-1 --format '{{.Image}}'
$base = docker image inspect $img --format '{{index .RepoDigests 0}}'
Get-Content -Raw Dockerfile.runner | docker build --build-arg "RUNNER_BASE=$base" -t dns-checker-runner:32.0.6 -
```

Если контейнер уже удалён, возьмите digest сохранённого исходного образа через `docker image ls --digests`. Если digest отсутствует, укажите проверенный version tag вручную. Образ не содержит кода, конфигурации или токенов проектов. После безопасной перерегистрации, из папки существующего Compose с его фактическим именем файла (здесь `compose.yaml` — пример), используйте `compose.runner.override.yaml` из DNS Checker:

```powershell
docker compose -p dns-checker-ci-private -f compose.yaml -f C:/__Python/TMOBILE/dns-checker/compose.runner.override.yaml up -d
docker compose -p dns-checker-ci-private -f compose.yaml -f C:/__Python/TMOBILE/dns-checker/compose.runner.override.yaml ps
```

Регистрация `./config.sh` должна проводиться в этом же новом Compose-проекте с теми же `-f` параметрами; сначала `run --rm --no-deps runner ./config.sh`, затем `up -d`. Сохраните исходные ограничения Compose (`cap_drop`, `no-new-privileges`, cpu, memory, pids), не монтируйте host Docker socket. Обновление образа runner само по себе не обновляет бинарники, сохранённые в томе `/home/runner`. Отдельный приватный workflow — дополнительный строгий Linux-прогон, hosted матрица остаётся обязательной; Docker внутри runner не вызывается. Локальные установки, GitHub runners и Docker builds должны быть подтверждены фактическим запуском, не только статической проверкой YAML.
