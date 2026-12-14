#!/bin/sh
# Запуск облегчённой версии в Entware на KeeneticOS. Не меняет настройки роутера.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export PATH="/opt/bin:/opt/sbin:$PATH"
case "${1:-}" in
  --help|-h) echo 'KeeneticOS / Entware: --install-deps (явное разрешение установки jq), остальные параметры как у OpenWrt Lite.'; exec sh "$root/check-dns-openwrt.sh" --help;;
esac
if [ ! -d /opt/bin ]; then echo 'Не найден Entware (/opt/bin). Откройте docs/ru/keenetic.md.' >&2; exit 2; fi
if [ "${1:-}" = --install-deps ]; then
  shift
  if ! command -v jq >/dev/null 2>&1 && ! command -v jsonfilter >/dev/null 2>&1; then
    command -v opkg >/dev/null 2>&1 || { echo 'opkg не найден.' >&2; exit 2; }
    opkg update && opkg install jq
  fi
fi
if ! command -v jq >/dev/null 2>&1 && ! command -v jsonfilter >/dev/null 2>&1; then echo 'Требуется jq: повторите запуск с --install-deps.' >&2; exit 2; fi
for cmd in awk sort mktemp timeout nslookup ping; do command -v "$cmd" >/dev/null 2>&1 || { echo "Нет команды $cmd; проверьте BusyBox/Entware." >&2; exit 2; }; done
exec sh "$root/check-dns-openwrt.sh" "$@"
