# Стабилизация 11.1–12.0

Результаты диагностики не являются доказательством полной доступности. Все внешние проверки запускаются явно.

## 11.1.0

Локальный doctor: зависимости, утилиты и конфигурация без раскрытия секретов. Команда tools doctor.

## 11.2.0

Защита входящего JSON: дубликаты, NaN, глубина, задержки DNS и ограничение параллельного приёма.

## 11.3.0

Проверка DDR через TLS к исходному IP, имя, цепочка сертификатов, IP SAN и ALPN; tools ddr-verify.

## 11.4.0

DNSSEC: точное NODATA с NSEC/NSEC3 без opt-out и отказ от неподтверждённого wildcard. tools dnssec-chain --negative.

## 11.5.0

DNSSEC: подписанные CNAME-цепочки, проверка каждой зоны, защита от циклов и ограничения глубины.

## 11.6.0

Точные порты DoH/DoQ/HTTP3, запрет неявной смены транспорта, реальные локальные DoH и DoT TLS-тесты.

## 11.7.0

Импорт контрольных DNS-источников из журнала BIND собственной зоны, только точный nonce; tools leak-log.

## 11.8.0

Атомарная публикация проверенной копии SQLite без перезаписи, аудит согласованности истории, обработка SQLite-ошибок. tools db-audit.

## 11.9.0

Браузерная проверка безопасного DOM, обработка некорректного SSE, обязательный интеграционный тест Chromium в CI (локальная HTTP-политика блокирует браузер).

## Примеры запуска (12.0)

```powershell
uv run python check_dns.py tools doctor
uv run python check_dns.py tools db-audit data/history.sqlite3 --limit 1000
uv run python check_dns.py tools ddr-verify --resolver 1.1.1.1 --target dns.example.com --port 853 --alpn dot
uv run --extra dnssec python check_dns.py tools dnssec-chain example.com --root-ds "$RootDS" --type AAAA --negative
uv run python check_dns.py tools leak-log probe.example.com --nonce "$Nonce" --log data/queries.log --allowed 192.0.2.0/24
```

Подставьте фактический Target из DDR, независимый актуальный корневой DS IANA и nonce из `tools leak-token`. Примеры доменов и CIDR не являются реальными результатами диагностики. DDR проверяет только TLS на явно указанном исходном IP, а не работоспособность DNS или автоматическую смену системных DNS. DoQ/H3 требуют `--extra quic`. DNSSEC проверяет положительные подписи, CNAME, точное NODATA и NXDOMAIN с явным closest encloser без opt-out. Wildcard-расширение, DNAME, некоторые формы отрицательных доказательств и неподписанные делегирования остаются INCONCLUSIVE. Ссылки: https://www.rfc-editor.org/rfc/rfc9462.html, https://www.rfc-editor.org/rfc/rfc4035.html, https://www.rfc-editor.org/rfc/rfc5155.html, https://www.rfc-editor.org/rfc/rfc6840.html.

Импорт BIND предназначен для журнала своей делегированной зоны, только для точного контрольного имени; формат категории queries описан в https://bind9.readthedocs.io/en/v9.20.16/reference.html. Не публикуйте журнал. Для реального DNS Leak необходим контролируемый авторитетный сервер. Снимки, SQLite, резервные копии и журнал приватны. Резервная копия публикуется после проверки через hard link: требуются файловая система с поддержкой hard links и отдельная папка; при отсутствии поддержки возвращается ошибка без перезаписи.

В лаборатории TUI доступны doctor, DDR TLS, импорт BIND и выбор положительной/отрицательной проверки DNSSEC. Аудит SQLite — в подразделе эксплуатации. CLI doctor требует уже запускаемое базовое окружение; это не установщик.

## Проверки на целевых платформах

В CI добавлен обязательный браузерный тест с Playwright/Chromium и опциональные реальные локальные тесты QUIC при наличии aioquic. В среде выпуска доступен Chromium без сетевой навигации, но локальные HTTP-адреса блокируются политикой браузера; DOM-тест использует синтетические события. PyInstaller, aioquic и Textual отсутствуют. `uv lock --offline` не разрешает зависимости из имеющегося кеша. Автономная сборка CI включает lock-файл, список разрешённых зависимостей и smoke-тест doctor; готовые бинарники не включены. Проверки Windows, macOS, физического роутера, внешних Telegram/Grafana и делегированной зоны должны быть выполнены на целевых системах.

## 12.0.0

Интеграция TUI, консервативный NXDOMAIN NSEC/NSEC3, QUIC smoke-тесты для CI, переносимые сборки с lock и документация.
