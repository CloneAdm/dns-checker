#!/bin/sh
# Автономная доставка Router Lite; только исходящие HTTPS-запросы, без удалённых команд.
set -eu
umask 077
root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export PATH="/opt/bin:/opt/sbin:$PATH"
fail() { printf '%s\n' "$*" >&2; exit 2; }
case "${1:-}" in
    --help|-h|'') cat <<'EOF'
Router Lite Agent: once DOMAIN | loop DOMAIN INTERVAL | retry
Требуются jq, curl с TLS, сертификаты CA, BusyBox и постоянная приватная папка.
Переменные: DNS_CHECKER_ROUTER_SPOOL, DNS_CHECKER_AGENT_NAME,
DNS_CHECKER_COLLECTOR_URL (HTTPS), DNS_CHECKER_AGENT_TOKEN;
DNS_CHECKER_NETWORK_PROFILE (по умолчанию router-lite).
При сбое отправки JSON остаётся в очереди. loop — до Ctrl+C.
EOF
    exit 0;;
esac
mode=$1; shift
for cmd in jq curl mktemp wc; do command -v "$cmd" >/dev/null 2>&1 || fail "Не найдена команда $cmd"; done
spool=${DNS_CHECKER_ROUTER_SPOOL:-}; agent=${DNS_CHECKER_AGENT_NAME:-}; collector=${DNS_CHECKER_COLLECTOR_URL:-}; token=${DNS_CHECKER_AGENT_TOKEN:-}; profile=${DNS_CHECKER_NETWORK_PROFILE:-router-lite}
case "$spool" in /*) :;; *) fail 'Укажите абсолютный путь приватной постоянной папки DNS_CHECKER_ROUTER_SPOOL';; esac
for value in "$agent" "$profile"; do case "$value" in ''|*[!a-zA-Z0-9_.-]*) fail 'Некорректное имя агента/профиля';; esac; [ "${#value}" -le 64 ] || fail 'Имя слишком длинное'; done
case "$collector" in https://?*) :;; *) fail 'Требуется HTTPS URL коллектора';; esac
case "$collector" in *[!a-zA-Z0-9.:/_-]*|*//*//*) fail 'Недопустимый URL коллектора';; esac
collector=${collector%/}
case "$token" in ''|*[!a-zA-Z0-9_.~-]*) fail 'Недопустимый токен агента';; esac
[ "${#token}" -ge 24 ] || fail 'Токен слишком короткий'
mkdir -p "$spool"; [ ! -L "$spool" ] || fail 'Папка очереди не должна быть символической ссылкой'
chmod 700 "$spool"
lock="$spool/.lock"; mkdir "$lock" 2>/dev/null || fail 'Очередь уже используется; после аварии удалите .lock только убедившись, что агент остановлен'
work=$(mktemp -d "$spool/.work.XXXXXXXX") || { rmdir "$lock"; exit 2; }
trap 'rm -rf "$work"; rmdir "$lock"' EXIT
trap 'exit 130' INT TERM HUP
send_pending() {
    # Отдельный heartbeat: отсутствие поддержки на старом сервере не блокирует отчёты.
    printf 'Authorization: Bearer %s\n' "$token" | curl -q --noproxy '*' --silent --show-error --fail --globoff --proto '=https' --max-time 20 --connect-timeout 5 --max-filesize 65536 --header @- --request POST --output "$work/heartbeat" "$collector/api/v1/heartbeat/$agent" || :
    sent=0
    for path in "$spool"/*.json; do
        [ -f "$path" ] && [ ! -L "$path" ] || continue
        [ "$sent" -lt 10 ] || break
        [ "$(wc -c < "$path")" -le 2004096 ] || continue
        jq -e --arg target "$collector" --arg agent "$agent" '.collector==$target and .payload.agent==$agent and (.payload.id|type=="string")' "$path" >/dev/null 2>&1 || continue
        id=$(jq -r '.payload.id' "$path"); jq -c '.payload' "$path" > "$work/payload"
        sent=$((sent+1))
        # Токен через stdin, не в аргументах curl и не в файле очереди.
        rm -f "$work/ack"
        if printf 'Authorization: Bearer %s\n' "$token" | curl -q --noproxy '*' --silent --show-error --fail --globoff --proto '=https' --max-time 20 --connect-timeout 5 --max-filesize 65536 --header @- --header 'Content-Type: application/json' --data-binary "@$work/payload" --output "$work/ack" "$collector/api/v1/ingest" && jq -e --arg id "$id" '.id==$id and .status=="stored"' "$work/ack" >/dev/null 2>&1; then
            rm "$path"; printf 'Доставлен %s\n' "$id"
        else printf 'Отчёт %s ожидает доставки\n' "$id" >&2; fi
    done
}
measure() {
    send_pending
    queued=0; for pending in "$spool"/*.json; do [ -f "$pending" ] || continue; queued=$((queued+1)); done
    [ "$queued" -lt 1000 ] || fail 'Очередь заполнена: 1000 отчётов; восстановите доставку'
    domain=${1%.}; [ -n "$domain" ] || fail 'Укажите домен'
    rm -f "$work"/*.tsv
    # Одно измерение, без изменения оригинальной конфигурации.
    if [ -f "$root/config.local.json" ]; then jq '.NoSave=false' "$root/config.local.json" > "$work/config.json"; else printf '{"NoSave":false}\n' > "$work/config.json"; fi
    rc=0; sh "$root/check-dns-openwrt.sh" --config "$work/config.json" --domain "$domain" --watch --watch-rounds 1 --output-dir "$work" || rc=$?
    [ "$rc" -le 1 ] || fail 'Диагностика завершилась ошибкой'
    set -- "$work"/*.tsv; [ "$#" -eq 1 ] && [ -f "$1" ] || fail 'Нет однозначного TSV-отчёта'
    [ "$(wc -c < "$1")" -le 1000000 ] || fail 'TSV слишком большой'
    [ -r /proc/sys/kernel/random/uuid ] || fail 'Нет источника UUID Linux'
    id=$(cat /proc/sys/kernel/random/uuid)
    jq -n --rawfile tsv "$1" --arg id "$id" --arg agent "$agent" --arg profile "$profile" --arg domain "$domain" -f "$root/router-report.jq" > "$work/report.json"
    jq -n --slurpfile payload "$work/report.json" --arg collector "$collector" '{collector:$collector,payload:$payload[0]}' > "$work/queue.json"
    [ ! -e "$spool/$id.json" ] || fail 'Повтор UUID'
    mv "$work/queue.json" "$spool/$id.json"
    send_pending
}
case "$mode" in
    retry) [ "$#" -eq 0 ] || fail 'retry без аргументов'; send_pending;;
    once) [ "$#" -eq 1 ] || fail 'once DOMAIN'; measure "$1";;
    loop) [ "$#" -eq 2 ] || fail 'loop DOMAIN INTERVAL'; case "$2" in ''|*[!0-9]*) fail 'Интервал 60–86400 секунд';; esac; [ "$2" -ge 60 ] && [ "$2" -le 86400 ] || fail 'Интервал 60–86400 секунд'; while :; do measure "$1"; sleep "$2"; done;;
    *) fail 'Неизвестное действие';;
esac
