# DNS Checker 3.1

Кроссплатформенная диагностика DNS, DDNS, ICMP и TCP-доступности. 40 DNS-позиций: российские публичные (13), операторские (10), международные (16), системная (1). Не меняет настройки сети. Операторские резолверы могут быть закрыты для чужих абонентов; фильтрующие DNS не эквивалентны нефильтрующим.

## Установка

Нужен Python 3.10+ и `dnspython[doh]`. Для ICMP в Linux нужен iputils ping. Windows использует .NET Ping через PowerShell, без разбора локализованного вывода. Bash и PowerShell запускают общий Python-движок.

Windows (PowerShell):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Set-ExecutionPolicy -Scope Process Bypass
.\check-dns.ps1 -Help
.\check-dns.ps1 -Domain example.com -Group RU
```

Если Python не установлен: `winget install -e --id Python.Python.3.13` и открыть новый терминал. Старый независимый от Python Windows-скрипт: `check-dns-native.ps1` (функции 3.0, без DoH/DoT и новой истории).

Linux (Debian/Ubuntu):

```bash
sudo apt install python3 python3-venv iputils-ping
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
./check-dns.sh --help
./check-dns.sh --domain example.com --group RU
```

Fedora: `sudo dnf install python3 iputils`; Arch: `sudo pacman -S python iputils`. Bash сам выбирает `.venv/bin/python`; `DNS_CHECKER_PYTHON` переопределяет интерпретатор. На macOS/BusyBox синтаксис ping может отличаться: поддержка не гарантируется, используйте `--no-ping`.

## Примеры

| Задача | Linux | Windows |
|---|---|---|
| Список | `--list` | `-List` |
| IPv4 и IPv6 | `--type Both` | `-Type Both` |
| 8 потоков | `--workers 8` | `-Workers 8` |
| Все транспорты | `--transport All` | `-Transport All` |
| Только TCP | `--tcp-only` | `-TcpOnly` |
| Свой DNS | `--group Custom --server 192.168.1.1` | `-Group Custom -Server '192.168.1.1'` |
| Порты | `--ports 443,80` | `-Ports '443,80'` |
| Ожидаемый IP | `--expected-ip 192.0.2.10 --exit-on-mismatch` | `-ExpectedIP '192.0.2.10' -ExitOnMismatch` |
| DNSSEC-флаг | `--dnssec` | `-Dnssec` |
| Другой конфиг | `--config ./other.json` | `-Config .\other.json` |
| Без отчёта | `--no-save` | `-NoSave` |
| Без истории | `--no-history` | `-NoHistory` |

```bash
./check-dns.sh example.com --group Global --transport All --type Both --workers 8 --no-ping
./check-dns.sh example.com --group Custom --server 8.8.8.8,1.1.1.1 --ports 443 --count 3
```

```powershell
.\check-dns.ps1 example.com -Group Global -Transport All -Type Both -Workers 8 -NoPing
.\check-dns.ps1 example.com -Group Custom -Server '8.8.8.8,1.1.1.1' -Ports '443' -Count 3
```

## Конфигурация

Приоритет: `config.json` → `config.local.json` (или явно выбранный `--config`) → CLI. JSON-объекты объединяются по верхнему уровню; массивы заменяются целиком. Для личного домена достаточно создать **неотслеживаемый** `config.local.json`:

```json
{"Domain":"example.com", "Group":"Global", "Transport":"All", "Workers":8, "Ports":[443]}
```

| Поле | Назначение |
|---|---|
| Domain, Group, Type | домен (IDN автоматически в punycode), группа, A/AAAA/Both |
| Resolvers, Server | каталог и дополнительные IP |
| Transport | Auto (UDP с TCP fallback), UDP (без fallback), TCP, DoH, DoT, All |
| Count, TimeoutMs | количество ICMP (1–20), тайм-аут в мс |
| DnsTimeoutSeconds, DnsTries | тайм-аут DNS на попытку (1–30 с), попытки (1–5) |
| Workers | 1–32 рабочих потока; 1 для последовательных замеров |
| Ports, ConnectTimeoutMs | до 20 TCP-портов, по умолчанию пусто; тайм-аут TCP |
| ExpectedIPs, ExitOnMismatch | ожидаемое точное множество IP по семейству, код 3 при расхождении |
| Dnssec | запрос DO/чтение AD; НЕ локальная DNSSEC-валидация |
| History, Html, Color | история, HTML, цветной вывод |
| OutputDir, NoSave, NoPing | путь отчётов относительно проекта, отключение записи/ICMP |
| Port, TcpOnly | порт обычного DNS; устаревший флаг TCP (поддерживается) |

В `Resolvers` можно указать `Name`, `DNS`, `Group`, необязательные `DoH` (HTTPS URL), `DoT` (имя сертификата), `Port` (обычный DNS) и `DoTPort` (по умолчанию 853). Список публичных IP унаследован из 3.0, доступность всех серверов не подтверждена. Шифрованные endpoints добавлены для Яндекс, Google, Cloudflare и Quad9; для других серверов их нужно указать вручную. DoH выполняет HTTPS с заданным bootstrap IP; DoT использует проверяемое имя TLS. Проверка сертификата не отключается. Источники: [Яндекс](https://dns.yandex.ru/), [Google](https://developers.google.com/speed/public-dns/docs/secure-transports), [Cloudflare](https://developers.cloudflare.com/1.1.1.1/encryption/), [Quad9](https://quad9.net/service/service-addresses-and-features/).

В режиме All неподдерживаемые шифрованные транспорты не создают лишних запросов. При явно выбранном DoH/DoT неподдерживаемый сервер получает `UNSUPPORTED`. System считывает DNS-серверы из системной конфигурации через dnspython; не воспроизводит Windows NRPT, hosts-файл, локальный кэш или все правила split-DNS. Режим Auto показывает фактически использованный UDP/TCP.

## Отчёты и диагностика

TXT, CSV (одна строка на IP/запрос), JSON (структурированный), HTML (автономный, без внешних ресурсов). IP пингуется один раз серией Count запросов; TCP-порты проверяются только при явном указании. История сравнивает DNS-статус и набор IP с последним совместимым отчётом для каждого DNS/типа/транспорта по тому же домену; TTL не сравнивается. Отчёты 3.0 без поля Records пропускаются.

Различия UDP/TCP и защищённого DNS одного резолвера — повод проверить перехват, но **не доказательство**. Кэш, CDN, география, фильтры и разные backend'ы тоже дают отличия. TIMEOUT и FAIL не означают, что домен или сервис недоступен. TCP OPEN означает лишь успешный handshake, не работоспособность приложения. Замер DNS_ms — общее время операции, включая повторные попытки, а не чистый RTT. Для бенчмарка используйте Workers=1 и несколько запусков.

Коды выхода: 0 — хотя бы один запрос вернул IP; 1 — ни одного успешного ответа с IP; 2 — конфигурация/зависимости/отчёт; 3 — подтверждённое отличие от ExpectedIPs при ExitOnMismatch; 130 — прерывание. Ошибка одного DNS не останавливает остальные.

## Docker

```bash
docker build -t dns-checker:3.1.0 .
docker run --rm dns-checker:3.1.0 example.com --group Global --no-ping --no-save
mkdir -p reports
docker run --rm -v "$PWD/reports:/app/reports" dns-checker:3.1.0 example.com --group RU --no-ping
```

Контейнер использует собственную сетевую конфигурацию, не обязательно совпадающую с хостом. Dockerfile подготовлен, локально образ не собирался.

## Tests / Git

```bash
python -m unittest discover -s tests -v
```

GitHub Actions: Windows/Linux, Python 3.10/3.13, тесты и проверка команд запуска. Реальные публичные DNS не используются в unit-тестах. Никогда не публикуйте личную конфигурацию или отчёты: они могут содержать адрес вашего устройства. `.gitignore` и `.dockerignore` защищают стандартные пути; при нестандартной папке отчётов добавьте её в исключения самостоятельно. Лицензия пока не выбрана.
