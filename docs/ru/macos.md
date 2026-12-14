# macOS

Откройте Terminal/iTerm2 в распакованном каталоге. Системные curl и ping обычно уже доступны.

```bash
bash ./check-dns.sh
./check-dns.sh --domain example.com --full --no-ping
```

uv автоматически подготовит окружение для Intel или Apple Silicon, если платформа поддерживается Astral. Полный DNS/TCP и TUI рассчитаны на общий Python-движок. Для ICMP предусмотрены BSD ping и ping6; при ошибке используйте `--no-ping`. В CI предусмотрена проверка macOS; локальная проверка на физическом Mac не проводилась.

## Возможности 6.0

[Диагностика сети, история и агенты](monitoring.md). Для трассировки установите штатные утилиты (tracert в Windows, traceroute/MTR в Unix). Основной TUI — prompt_toolkit, экспериментальный Textual — `--tui --textual`. Дополнительные проверки включаются явно.
