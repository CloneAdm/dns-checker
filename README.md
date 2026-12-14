# DNS Checker 4.0

Кроссплатформенная утилита диагностики DNS, DDNS и сетевой доступности. Python 3.10+, `uv`, `dnspython[doh]` и Rich. Windows, Linux, Docker; облегчённый вариант для OpenWrt/BusyBox. Rust не требуется: сетевые операции преимущественно ожидают I/O, а пул потоков уже обеспечивает параллельность.

## Быстрый старт

Установите [uv](https://docs.astral.sh/uv/getting-started/installation/) и Git. На Linux для ICMP установите системный `ping` (`iputils-ping` на Debian/Ubuntu). Windows использует .NET Ping через PowerShell.

```powershell
# Windows PowerShell
winget install --id astral-sh.uv -e
# Откройте новый терминал после установки
uv sync
uv run python check_dns.py
# либо, если выполнение локальных скриптов разрешено:
.\check-dns.ps1
```

```bash
# Linux, из корня проекта
uv sync
./check-dns.sh
# или
uv run python check_dns.py
```

При запуске без аргументов в интерактивном терминале открывается цветное меню. Любой параметр включает CLI (кроме явного `--tui`). При перенаправлении ввода/вывода без TTY выполняется обычная диагностика, без запроса ввода. Для сценариев используйте `--run` / `-Run`, для меню `--tui` / `-Tui`. `NO_COLOR=1` или `--no-color` отключает цвета, если терминал не поддерживает их. Русская документация; интерфейс на английском для совместимости терминалов. Ctrl+C прекращает мониторинг; выполняющиеся сетевые операции могут завершаться по своим тайм-аутам.

### uv и воспроизводимость

`pyproject.toml` задаёт зависимости и dev-группу (pytest). В этой сборке нет `uv.lock`: локальный доступ к PyPI заблокирован. На машине с интернетом выполните:

```bash
uv lock
uv sync --locked
uv run --locked pytest -v
# добавьте uv.lock в Git после успешной генерации
```

`uv sync --no-dev` устанавливает только runtime. В Docker и CI при отсутствии lock используется обычное разрешение зависимостей; после коммита lock Docker проверяет `--locked`. При необходимости без uv: `python -m pip install -r requirements.txt`, затем `python check_dns.py`; оба лаунчера сначала ищут uv, затем локальную .venv или системный Python. `DNS_CHECKER_PYTHON` позволяет явно выбрать исполняемый файл Python. Старая Windows-реализация `check-dns-native.ps1` остаётся доступна без Python, но не имеет новых возможностей 4.0.

## Меню

| Клавиша | Действие |
|---|---|
| 1–5 | Домен, группа, A/AAAA/Both, транспорт, число потоков |
| 6–9 | ICMP, TCP-порты, авторитетные NS, признаки перехвата |
| C / E | Свои DNS и ожидаемые IP |
| T / O / D | Тайм-ауты и попытки, отчёты и цвета, DNSSEC AD |
| P | Предустановки quick/full/ddns |
| S | Сохранить текущие настройки в игнорируемый config.local.json (с подтверждением) |
| R / W | Диагностика / мониторинг (0 циклов = непрерывно) |
| L / Q | Список резолверов / выход |

Quick отключает дополнительные проверки и ping; Full включает все доступные транспорты, авторитетные NS и контроль .invalid; DDNS включает историю, авторитетные NS и ping. TCP-порты всегда задаются отдельно; пресеты сохраняют пользовательский список. Результаты включают цветной прогресс, подробные таблицы, список уникальных IP, скорость DNS, диагностическую оценку с рекомендациями. Оценка не является формальным доказательством вмешательства или доступности приложения.

## CLI (Windows / Linux)

```powershell
.\check-dns.ps1 -Help
.\check-dns.ps1 -List -Group RU
.\check-dns.ps1 -Domain example.com -Full -Type Both -Ports '443,80'
.\check-dns.ps1 -Domain example.com -Watch -WatchInterval 60 -WatchRounds 10
.\check-dns.ps1 -Run
```

```bash
./check-dns.sh --help
./check-dns.sh --list --group RU
./check-dns.sh --domain example.com --full --type Both --ports 443,80
./check-dns.sh --domain example.com --watch --watch-interval 60 --watch-rounds 10
./check-dns.sh --run
```

Дополнительные параметры: `--group All|RU|ISP|Global|System|Custom`, `--server IP[,IP]` (repeatable), `--transport Auto|UDP|TCP|DoH|DoT|All`, `--workers 1..32`, `--count`, `--timeout-ms`, `--dns-timeout`, `--dns-tries`, `--connect-timeout-ms`, `--expected-ip IP[,IP]`, `--authoritative`, `--authority-resolver`, `--authority-transport`, `--authority-budget`, `--interception`, `--dnssec`, `--tls-ca-file`, `--no-ping`, `--no-save`, `--no-history`, `--no-html`, `--no-color`, `--output-dir`, `--config`, `--exit-on-mismatch`, `--exit-on-change`. Полная справка выводится `--help`. PowerShell использует соответствующие параметры PascalCase (например, `-DnsTimeout`, `-ExpectedIP`, `-NoPing`).

## Настройки и конфиденциальность

`config.json` содержит все рабочие параметры и 40 DNS-позиций: RU (13), ISP (10), Global (16), System (1). ISP-серверы могут отвечать только своим абонентам. Список не является гарантией текущей доступности или открытой рекурсии. Редактируйте `config.local.json` для индивидуальных настроек (только изменяемые ключи):

```json
{
  "Domain": "example.com",
  "Group": "RU",
  "Transport": "All",
  "Workers": 8,
  "Count": 3,
  "DnsTimeoutSeconds": 3,
  "Ports": [443],
  "ExpectedIPs": [],
  "WatchIntervalSeconds": 60,
  "WatchRounds": 0
}
```

Порядок: базовый config.json → config.local.json (или выбранный `--config`) → CLI. Массивы заменяются целиком. Меню меняет рабочие настройки текущего процесса и записывает локальный файл только по явному `S`. Персональный файл, отчёты, .venv и Git-метаданные исключены из Docker-контекста; локальный конфиг и отчёты также исключены из Git. Не публикуйте диагностические отчёты без проверки их содержания: они содержат домены, IP и порты. DNS-запросы передаются выбранным резолверам; приложение не использует телеметрию.

## Диагностические функции

- UDP, TCP, Auto (UDP → TCP при TC), DoH, DoT; пул потоков, тайм-ауты, повторы. DoH/DoT только у резолверов с настроенными endpoint; обязательная проверка TLS. `--dnssec` запрашивает DNSSEC и показывает флаг AD (заявление резолвера, не самостоятельная валидация).
- A и AAAA, CNAME, TTL, IP, статус, время ответа; сравнение транспорта одного DNS. ICMP проверяется один раз для каждого уникального IP; TCP — только для явно заданных портов (максимум 20).
- Авторитетные NS: поиск ближайшей зоны через выбранный bootstrap, разрешение адресов NS, запрос к ним с RD=0, проверка AA. Бюджет времени и числа NS; по умолчанию не обращается к частным/зарезервированным адресам NS. Это не полноценный итеративный DNS trace от root. CNAME и несовпадающие авторитетные ответы не интерпретируются как подтверждённая подмена.
- Возможный перехват: случайный контрольный домен в зарезервированной зоне `.invalid`, сравнение ответов обычного и защищённого транспорта. Положительная запись .invalid — аномалия; несовпадения также возможны из-за CDN, кеша и политики резолвера. Отсутствие сигнала не исключает фильтрацию; недоступные проверки помечаются как неопределённые.
- История: сравнение набора IP и статуса с последними подходящими JSON-отчётами по домену/резолверу/транспорту/типу; TTL не считается изменением IP. Мониторинг повторяет диагностику в foreground, фиксирует IP_CHANGE/STATUS_CHANGE. Интервал между циклами, а не между их началами. `--watch-rounds 0` до Ctrl+C; уведомления — консоль и отчёты (без внешнего сервиса).
- TXT, CSV (основные DNS-записи), JSON (все данные), HTML (автономные графики, таблицы, оценка; без JS/CDN). JSON публикуется атомарно после других отчётов. Локальный отчёт не пересылается автоматически. `--no-save` не сохраняет отчёты; мониторинг всё равно сравнивает циклы в памяти.

Коды выхода: 0 — хотя бы один положительный ответ; 1 — нет положительного ответа; 2 — ошибка конфигурации/отчёта/зависимостей; 3 — ожидаемый IP отличается при `--exit-on-mismatch`; 4 — изменение при `--exit-on-change`; 130 — Ctrl+C. Код 0 не гарантирует успешность всех проверок.

## OpenWrt / BusyBox

Минимальный режим без Python: перенесите `check-dns-openwrt.sh`, `config.json` и при необходимости `config.local.json` в одну папку на роутере. Нужны BusyBox (`ash`, `nslookup`, `ping`, `timeout`, стандартные утилиты) и `jsonfilter` либо `jq`.

```sh
sh check-dns-openwrt.sh --help
sh check-dns-openwrt.sh --domain example.com --group RU --type Both
sh check-dns-openwrt.sh --domain example.com --watch --watch-interval 60 --watch-rounds 3
```

Lite — обычный DNS последовательно (транспорт выбирает nslookup), A/AAAA, ping, изменения между циклами, TSV в `/tmp/dns-checker`. Никаких изменений настроек роутера. Нет надёжного управления DNS TCP, DoH/DoT, авторитетных NS, Rich/TUI и HTML. Для полного режима нужны Python 3.10+, совместимые зависимости dnspython, httpx, Rich и ping; доступность пакетов зависит от архитектуры, версии OpenWrt и свободного места. `uv` может отсутствовать для платформы; допускается установка через системный Python. Не устанавливайте пакеты на роутер без проверки ресурсов. В этой сборке BusyBox протестирован на Linux, не на реальном роутере.

## Docker

```bash
docker build -t dns-checker:4.0.0 .
docker run --rm -it dns-checker:4.0.0 --tui
docker run --rm dns-checker:4.0.0 --domain example.com --full --no-ping --no-save
docker compose up --build
```

Compose запускает пример мониторинга с именованным томом reports. Для сохранения отчётов вне контейнера используйте том или writable bind mount с разрешениями для UID 10001. Контейнер работает без root; для ICMP могут потребоваться разрешения среды (не включайте привилегированный режим автоматически). Не добавляйте личный конфиг в образ. При необходимости монтируйте его read-only отдельно и передавайте `--config`. Docker-сеть не идентична сети хоста. Dockerfile и Compose включены, сборка проверяется в CI; локально Docker недоступен.

## Тесты

```bash
uv run pytest -v
# без uv, если зависимости уже установлены
python -m pytest -v
```

Локальные тесты без внешнего интернета: парсинг, конфиг, CLI, TUI, отчёты, оценка, DDNS, TCP и локальные серверы UDP/TCP (fallback), DoH/DoT с проверкой сертификата, авторитетные ответы, BusyBox. TLS-тесты требуют `openssl`; BusyBox-тесты — `busybox` и `jq`. GitHub Actions проверяет Windows/Linux, Python 3.10/3.13 и Docker. В текущей среде Windows, Docker, OpenWrt-устройство и публичные DNS не проверены.

## Git / другой аккаунт

В полном архиве есть `.git` с коммитами и тегами v3.0.0, v3.1.0, v4.0.0. Публичный ZIP содержит только отслеживаемые файлы. Bundle содержит Git-историю. Публикуйте из полного репозитория или клонируйте bundle. Используйте адрес реально созданного репозитория.

```bash
gh auth status
gh auth login --hostname github.com
# Если нужный аккаунт уже добавлен: gh auth switch --hostname github.com --user YOUR_LOGIN
gh auth setup-git
git status
git log --oneline -3
git remote -v
git remote add origin https://github.com/YOUR_LOGIN/dns-checker.git
# Если origin уже существует: git remote set-url origin https://github.com/YOUR_LOGIN/dns-checker.git
git fetch origin
git push -u origin main
git push origin --tags
```

Не используйте `--force`. Если в удалённом репозитории уже есть несовместимая история, создайте отдельную ветку (`git push -u origin main:refs/heads/dns-checker-v4`), либо клонируйте удалённый репозиторий, перенесите отслеживаемые файлы из публичного ZIP, проверьте diff, затем закоммитьте. Лицензия не выбрана; перед публичным распространением определите условия лицензирования.
