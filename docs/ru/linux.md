# Linux

Для Debian/Ubuntu при необходимости установите системные утилиты:

```bash
sudo apt install curl iputils-ping ca-certificates
```

Для Fedora: `sudo dnf install curl iputils ca-certificates`; Arch: `sudo pacman -S curl iputils ca-certificates`. Сам загрузчик не вызывает sudo. Распакуйте проект и выполните:

```bash
cd dns-checker
bash ./check-dns.sh
```

uv, Python, .venv и зависимости подготавливаются автоматически. При использовании SSH нужен TTY (`ssh -t`). Для автоматизации `./check-dns.sh --run` или параметры CLI; `--watch --watch-interval 60` для мониторинга. `DNS_CHECKER_OFFLINE=1 ./check-dns.sh` запрещает сетевую установку (потребуются уже доступные зависимости). Отчёты в reports/. Если ping требует привилегий, настройте системную утилиту штатным способом либо отключите ICMP через `--no-ping`.

## Возможности 6.0

[Диагностика сети, история и агенты](monitoring.md). Для трассировки установите штатные утилиты (tracert в Windows, traceroute/MTR в Unix). Основной TUI — prompt_toolkit, экспериментальный Textual — `--tui --textual`. Дополнительные проверки включаются явно.
