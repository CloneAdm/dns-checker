# Windows

Начиная с 32.0.17 перенаправленный вывод Python CLI по умолчанию UTF-8. Для старого PowerShell настройте декодирование UTF-8 в вызывающей оболочке; явно заданный `PYTHONIOENCODING` сохраняется. Интерактивный терминал не перенастраивается.

Распакуйте архив в папку с правом записи, откройте Windows Terminal / PowerShell. Используйте UTF-8, современный терминал и размер около 100×28.

```powershell
cd C:\dns-checker
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1
```

Загрузчик автоматически найдёт/установит uv локально, подготовит Python, .venv и зависимости. При первом запуске нужен интернет; политики системы не меняются. Если ExecutionPolicy ограничена администратором, используйте разрешённый корпоративный способ запуска. Примеры:

```powershell
.\check-dns.ps1 -Help
.\check-dns.ps1 -Domain example.com -Full -Type Both -Ports '443,80'
.\check-dns.ps1 -Watch -WatchInterval 60
```

В меню: стрелки, Enter, Tab, мышь, F5, F2, Esc. При проблемах с доступом к PyPI настройте доверенный индекс uv; не отключайте TLS. При наличии готового окружения `$env:DNS_CHECKER_PYTHON='C:\path\python.exe'`. При необходимости автономной диагностики используйте `check-dns-native.ps1` (старый функционал, без TUI и DoH/DoT). Личный домен храните в `config.local.json`. Отчёты — `reports/`.

## Возможности 6.0

[Диагностика сети, история и агенты](monitoring.md). Для трассировки установите штатные утилиты (tracert в Windows, traceroute/MTR в Unix). Основной TUI — prompt_toolkit, экспериментальный Textual — `--tui --textual`. Дополнительные проверки включаются явно.
