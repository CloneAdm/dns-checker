# Docker / Compose

Установите Docker штатным способом для ОС. Контейнер собирается с uv и непривилегированным пользователем.

```bash
docker build -t dns-checker:6.0.0 .
docker run --rm -it dns-checker:6.0.0 --tui
docker run --rm dns-checker:6.0.0 --domain example.com --full --no-ping --no-save
docker compose up -d --build
docker compose logs -f
docker compose down
```

Compose сохраняет отчёты в именованном томе, ICMP отключён (capabilities сброшены). Для личной цели измените command локально или передайте CLI. Сеть контейнера может отличаться от сети хоста. Локальный конфиг не включён в образ. Сборка предусмотрена в CI, в текущей среде Docker недоступен.

## Возможности 6.0

[Диагностика сети, история и агенты](monitoring.md). Для трассировки установите штатные утилиты (tracert в Windows, traceroute/MTR в Unix). Основной TUI — prompt_toolkit, экспериментальный Textual — `--tui --textual`. Дополнительные проверки включаются явно.
