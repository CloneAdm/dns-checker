# OpenWrt / BusyBox Lite

Скопируйте `check-dns-openwrt.sh`, `config.json` и при необходимости `config.local.json` в `/tmp/dns-checker-project` через SCP или SFTP. Для старого SCP может потребоваться `scp -O`. На роутере откройте SSH и проверьте `busybox`, `nslookup`, `ping`, `timeout`, `awk`, `jsonfilter` или `jq`. При отсутствии JSON-утилиты установите jq через менеджер пакетов, соответствующий прошивке (opkg/apk). Не устанавливайте пакеты от другой архитектуры.

```sh
cd /tmp/dns-checker-project
sh check-dns-openwrt.sh --help
sh check-dns-openwrt.sh --group RU --type Both
sh check-dns-openwrt.sh --watch --watch-interval 60
```

Lite: последовательный обычный DNS, A/AAAA при поддержке nslookup, ping, TSV, мониторинг. Нет uv, Python, DoH/DoT, гарантированного TCP-транспорта, авторитетных проверок, HTML и полноэкранного TUI. Отчёты по умолчанию `/tmp/dns-checker`; содержимое /tmp исчезнет после перезагрузки. Программа не меняет firewall, маршрутизацию или DNS. При ошибке отсутствующей утилиты используйте пакет своей версии OpenWrt.

## Возможности 6.0

[Диагностика сети, история и агенты](monitoring.md). Облегчённый режим сохраняет прежний набор функций; SQLite, Textual, DoH/DoT и полноценный агент требуют отдельного совместимого Python-окружения. Не устанавливайте uv на роутер автоматически.
