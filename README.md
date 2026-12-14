# DNS Checker 5.0

[English README](README.en.md) · [История изменений](CHANGELOG.md)

Кроссплатформенная утилита диагностики DNS, DDNS и доступности сети. Основной язык проекта — русский. В Windows и Linux открывается полноэкранный интерфейс с клавиатурой и мышью. Для роутеров предусмотрен облегчённый режим.

## Быстрый запуск

Windows (PowerShell):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1
```

Linux / macOS (Bash):

```bash
bash ./check-dns.sh
```

При первом запуске загрузчик ищет uv в PATH или `.tools/uv`, при отсутствии загружает официальный установщик Astral по HTTPS, устанавливает uv локально и запускает `uv run`. uv автоматически создаёт `.venv`, устанавливает подходящий Python при необходимости и синхронизирует зависимости. Требуются доступ к Astral/GitHub/PyPI, права записи в каталог и на Unix — curl. Системный PATH и политика PowerShell не меняются. При наличии `uv.lock` запуск использует `--locked`. Для запрета сетевой установки установите `DNS_CHECKER_OFFLINE=1`; для заранее установленного окружения задайте `DNS_CHECKER_PYTHON` (путь к Python, зависимости должны быть установлены).

## Управление

- Стрелки ↑ ↓ — выбор пункта; Enter — выполнить или открыть диалог.
- Tab / Shift+Tab — фокус между меню и прокручиваемым журналом; мышь — клик по пунктам, прокрутка и работа в диалогах.
- F5 — запуск, F2 — запись личных настроек, Esc / Ctrl+C — запрос остановки после текущего цикла или выход, если проверка не выполняется.
- «Сводка и задержки» — распределение статусов, диаграммы времени ответов, уникальные IP, оценка.
- «Сценарий проверки» — быстрый, полный или DDNS. TCP-порты задаются вручную.

Прогресс DNS обновляется в процессе опроса, затем отображаются остальные этапы и итоговая статистика. Во время сканирования конфигурация заблокирована. Остановка мониторинга не прерывает уже запущенный сетевой запрос. Рекомендуется терминал от 100×28 символов с UTF-8, например Windows Terminal. Без TTY запуск без аргументов выполняет диагностику, не ожидая ввода. `--tui` принудительно открывает меню только в интерактивном терминале.

## CLI и конфигурация

```bash
./check-dns.sh --help
./check-dns.sh --list --group RU
./check-dns.sh --domain example.com --full --type Both --ports 443,80
./check-dns.sh --watch --watch-interval 60 --watch-rounds 0
```

```powershell
.\check-dns.ps1 -Help
.\check-dns.ps1 -Domain example.com -Full -Type Both -Ports '443,80'
.\check-dns.ps1 -Watch -WatchInterval 60
```

`config.json` — общий каталог из 40 позиций и настройки. `config.local.json` (игнорируется Git) переопределяет отдельные ключи. CLI имеет высший приоритет. `--config` / `-Config` выбирает альтернативный файл переопределений. JSON-ключи и коды DNS оставлены стабильными для совместимости с предыдущими отчётами. Скопируйте `config.local.example.json` в `config.local.json` и измените домен. Пример локальной конфигурации:

```json
{"Domain":"example.com","Group":"RU","Transport":"All","Workers":8,"Count":3,"Ports":[443]}
```

| Ключи | Назначение |
|---|---|
| Domain, Group, Type, Transport | Цель, группа, A/AAAA/Both, Auto/UDP/TCP/DoH/DoT/All |
| Resolvers, Server, Port | Каталог, дополнительные IP, обычный DNS-порт |
| Workers, DnsTimeoutSeconds, DnsTries | Параллелизм, тайм-аут и попытки DNS |
| Count, TimeoutMs, NoPing | Серия ICMP, тайм-аут, отключение |
| Ports, ConnectTimeoutMs | Явно заданные TCP-порты и тайм-аут |
| ExpectedIPs, ExitOnMismatch | Ожидаемые IP, код 3 при несовпадении |
| Authoritative, AuthorityResolver, AuthorityTransport, AuthorityBudgetSeconds | Поиск зоны и проверка NS, bootstrap и бюджет |
| AuthorityMaxLabels, AuthorityMaxNS, AuthorityMaxIPsPerNS, AuthorityPort, AuthorityAllowPrivate | Ограничения NS; частные NS только по явному разрешению |
| Interception, Dnssec, TLSCAFile | Аномалии, запрос DNSSEC, доверенный CA |
| History, Html, NoSave, OutputDir, Color | История, HTML, запись отчётов, цвет CLI |
| Watch, WatchIntervalSeconds, WatchRounds, ExitOnChange | Мониторинг, интервал, число циклов, код 4 |

Группы: All, RU (российские), ISP (операторские), Global, System, Custom. Серверы операторов могут не отвечать из чужой сети. Auto выполняет UDP с переходом на TCP при усечении; DoH/DoT работают для записей каталога с соответствующими адресами, TLS проверяется. AD — утверждение резолвера, не локальная криптографическая валидация. Контроль `.invalid` и сравнение транспортов обнаруживают признаки, но не доказывают перехват. Авторитетный поиск зависит от bootstrap, это не полный trace от корня. ICMP может блокироваться; TCP handshake не проверяет приложение.

Отчёты TXT, CSV, JSON, автономный HTML с графиками сохраняются в `reports/`. История сравнивает записи по домену, DNS, транспорту и типу. Мониторинг работает в текущем процессе. Коды: 0 — есть положительный ответ, 1 — нет, 2 — ошибка, 3 — ожидаемый IP не совпал (если включено), 4 — изменение (если включено), 130 — прерывание CLI.

## Инструкции по платформам

| Платформа | Русский | English |
|---|---|---|
| Windows | [Инструкция](docs/ru/windows.md) | [Guide](docs/en/windows.md) |
| Linux | [Инструкция](docs/ru/linux.md) | [Guide](docs/en/linux.md) |
| macOS | [Инструкция](docs/ru/macos.md) | [Guide](docs/en/macos.md) |
| Docker | [Инструкция](docs/ru/docker.md) | [Guide](docs/en/docker.md) |
| OpenWrt / BusyBox | [Инструкция](docs/ru/openwrt.md) | [Guide](docs/en/openwrt.md) |
| KeeneticOS / Entware | [Инструкция](docs/ru/keenetic.md) | [Guide](docs/en/keenetic.md) |

## Разработка

```bash
uv lock
uv sync --locked
uv run --locked pytest -v
```

`check_dns.py` — движок; `advanced.py` — дополнительные проверки; `dashboard.py` — оконный интерфейс; `console_ui.py` — Rich/оценка; `check-dns-native.ps1` — автономный старый вариант Windows; `check-dns-openwrt.sh` и `check-dns-keenetic.sh` — Lite. `uv.lock` генерируется при доступе к реестру; не публикуйте выдуманный lock-файл. GitHub Actions проверяет Windows/Linux/macOS и сборку Docker. Личный конфиг, отчёты, окружение и локальный uv исключены из Git. Исторические коммиты сохранены без переписывания.

## Источники идей

- [Trippy](https://trippy.rs/) — панель статистики и задержек.
- [btop](https://github.com/aristocratos/btop) — мышь, рамки и оконная организация.
- [Doggo](https://doggo.mrkaran.dev/docs/) — читаемые цветные DNS-таблицы.
- [prompt_toolkit](https://python-prompt-toolkit.readthedocs.io/en/stable/pages/full_screen_apps.html) — полноэкранный интерфейс.
- [uv](https://docs.astral.sh/uv/reference/installer/) — локальная установка без изменения PATH.

Реализация собственная, исходный код перечисленных утилит не копировался. Лицензия пока не назначена владельцем.
