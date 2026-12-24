#!/bin/sh
# Облегчённая диагностика BusyBox/OpenWrt: общий JSON, без Python и eval.
set -efu
export LC_ALL=C
root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
base="$root/config.json"; overlay="$root/config.local.json"
domain_arg= group_arg= type_arg= count_arg= timeout_arg= dns_timeout_arg= tries_arg= server_arg= output_arg= watch_arg= rounds_arg=
no_ping_arg= no_save_arg= list=0
help() {
    cat <<'EOF'
DNS Checker 5.0 / OpenWrt Lite
Использование: sh check-dns-openwrt.sh [--domain HOST] [--group All|RU|ISP|Global|System|Custom]
  --config FILE         Файл переопределений JSON (по умолчанию config.local.json)
  --type A|AAAA|Both    --server IP[,IP]   --count N   --timeout-ms N
  --dns-timeout N       --dns-tries N     --no-ping  --no-save
  --output-dir DIR      --list            --version  --help
  --watch               --watch-interval N  --watch-rounds N (0 = до Ctrl+C)
Используются BusyBox nslookup, ping, timeout и jsonfilter (или jq). Только обычный DNS;
без гарантированного выбора TCP, DoH/DoT, проверки NS, TLS и HTML.
Отчёты TSV: /tmp/dns-checker. Настройки роутера не меняются.
EOF
}
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
need() { [ "$#" -ge 2 ] || fail "missing value for $1"; }
watch_on=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h) help; exit 0;; --version) echo '5.0.0 (OpenWrt Lite)'; exit 0;;
        --list) list=1;; --no-ping) no_ping_arg=true;; --no-save) no_save_arg=true;; --watch) watch_on=true;;
        --config) need "$@"; overlay=$2; [ -f "$overlay" ] || fail 'config not found'; shift;;
        --domain) need "$@"; domain_arg=$2; shift;; --group) need "$@"; group_arg=$2; shift;;
        --type) need "$@"; type_arg=$2; shift;; --count) need "$@"; count_arg=$2; shift;;
        --timeout-ms) need "$@"; timeout_arg=$2; shift;; --dns-timeout) need "$@"; dns_timeout_arg=$2; shift;;
        --dns-tries) need "$@"; tries_arg=$2; shift;; --server) need "$@"; server_arg="$server_arg $2"; shift;;
        --output-dir) need "$@"; output_arg=$2; shift;; --watch-interval) need "$@"; watch_arg=$2; shift;;
        --watch-rounds) need "$@"; rounds_arg=$2; shift;;
        *) fail "unknown option: $1 (see --help)";;
    esac; shift
done
[ -r "$base" ] || fail 'config.json missing'
if command -v jsonfilter >/dev/null 2>&1; then
    json() { jsonfilter -i "$1" -e "@$2" 2>/dev/null; }
elif command -v jq >/dev/null 2>&1; then
    # Оператор // в jq считает false отсутствием значения; сохраняем явные флаги.
    json() { jq -r "$2 | select(. != null) | if type==\"object\" or type==\"array\" then tojson else . end" "$1"; }
else fail 'install jsonfilter (OpenWrt) or jq (generic Linux)'; fi
for file in "$base" "$overlay"; do
    if [ -f "$file" ]; then json "$file" '.' >/dev/null 2>&1 || { # Корневое выражение jsonfilter задаётся символом @.
        if command -v jsonfilter >/dev/null 2>&1; then jsonfilter -i "$file" -e '@' >/dev/null 2>&1 || fail "invalid JSON: $file"; else fail "invalid JSON: $file"; fi
    }; fi
done
get() {
    v=''; if [ -f "$overlay" ]; then v=$(json "$overlay" ".$1" || :); fi
    if [ -z "$v" ]; then v=$(json "$base" ".$1" || :); fi
    printf '%s' "${v:-$2}"
}
domain=${domain_arg:-$(get Domain example.com)}; domain=${domain%.}
group=${group_arg:-$(get Group All)}; kind=${type_arg:-$(get Type A)}
count=${count_arg:-$(get Count 3)}; timeout_ms=${timeout_arg:-$(get TimeoutMs 1500)}
dns_timeout=${dns_timeout_arg:-$(get DnsTimeoutSeconds 3)}; tries=${tries_arg:-$(get DnsTries 1)}
output=${output_arg:-$(get OpenWrtOutputDir /tmp/dns-checker)}
no_ping=${no_ping_arg:-$(get NoPing false)}; no_save=${no_save_arg:-$(get NoSave false)}
watch=${watch_on:-$(get Watch false)}; interval=${watch_arg:-$(get WatchIntervalSeconds 60)}; rounds=${rounds_arg:-$(get WatchRounds 0)}
case "$group" in All|RU|ISP|Global|System|Custom) :;; *) fail 'invalid group';; esac
case "$kind" in A|AAAA) kinds=$kind;; Both) kinds='A AAAA';; *) fail 'invalid record type';; esac
printf '%s\n' "$domain" | awk 'length($0)<=253 && /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ {n=split($0,a,"."); for(i=1;i<=n;i++) if(length(a[i])<1 || length(a[i])>63 || a[i] ~ /^-/ || a[i] ~ /-$/) exit 1; ok=1} END{if(!ok)exit 1}' || fail 'invalid domain; use ASCII/punycode'
range() { case "$1" in ''|*[!0-9]*) fail "invalid $4";; esac; [ "$1" -ge "$2" ] && [ "$1" -le "$3" ] || fail "$4 out of range"; }
range "$count" 1 20 count; range "$timeout_ms" 100 15000 timeout; range "$dns_timeout" 1 30 dns-timeout; range "$tries" 1 5 dns-tries; range "$interval" 5 86400 watch-interval; range "$rounds" 0 100000 watch-rounds
for val in "$no_ping" "$no_save" "$watch"; do case "$val" in true|false|1|0) :;; *) fail 'invalid boolean';; esac; done
is_true() { [ "$1" = true ] || [ "$1" = 1 ]; }
for cmd in awk sort mktemp timeout; do command -v "$cmd" >/dev/null 2>&1 || fail "$cmd required"; done
# Берём массив целиком из файла с наивысшим приоритетом.
catfile=$base
if [ -f "$overlay" ] && [ -n "$(json "$overlay" '.Resolvers' || :)" ]; then catfile=$overlay; fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/dns-checker.XXXXXX") || fail 'mktemp failed'
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
catalog="$tmp/catalog"; : > "$catalog"
# Разделитель — табуляция; удаляем управляющие символы из названий.
idx=0
while :; do
    address=$(json "$catfile" ".Resolvers[$idx].DNS" || :); [ -n "$address" ] || break
    name=$(json "$catfile" ".Resolvers[$idx].Name" || :); g=$(json "$catfile" ".Resolvers[$idx].Group" || :)
    enabled=$(json "$catfile" ".Resolvers[$idx].Enabled" || :)
    idx=$((idx+1)); [ "$idx" -le 500 ] || fail 'too many resolvers'
    case "$enabled" in false|0) continue;; esac
    if [ "$group" = All ] || [ "$group" = "$g" ]; then
        case "$address" in SYSTEM) :;; *[!0-9a-fA-F:.]*|'') fail "invalid resolver: $address";; esac
        printf '%s\t%s\t%s\n' "$g" "$address" "$(printf '%s' "$name" | tr '\t\r\n' '   ')" >> "$catalog"
    fi
done
if [ -z "$server_arg" ]; then
    serverfile=$base
    if [ -f "$overlay" ] && [ -n "$(json "$overlay" '.Server' || :)" ]; then serverfile=$overlay; fi
    idx=0
    while :; do v=$(json "$serverfile" ".Server[$idx]" || :); [ -n "$v" ] || break; server_arg="$server_arg $v"; idx=$((idx+1)); [ "$idx" -le 500 ] || fail 'too many custom resolvers'; done
fi
for address in $(printf '%s' "$server_arg" | tr ',' ' '); do
    case "$address" in *[!0-9a-fA-F:.]*|'') fail "invalid resolver: $address";; esac
    printf 'Custom\t%s\t%s\n' "$address" "$address" >> "$catalog"
done
awk -F '\t' '!seen[$2]++' "$catalog" > "$tmp/selected"; mv "$tmp/selected" "$catalog"
[ -s "$catalog" ] || fail 'no resolvers selected'
if [ "$list" -eq 1 ]; then printf 'Group\tDNS\tProvider\n'; cat "$catalog"; exit 0; fi
# BusyBox standalone shell/timeout can resolve bare names to applets before PATH.
# Explicit PATH opt-in must pass an executable pathname (including a slash).
path_nslookup() {
    remaining_path=${PATH-}
    while :; do
        component=${remaining_path%%:*}
        executable=${component:-.}/nslookup
        if [ -f "$executable" ] && [ -x "$executable" ]; then
            printf '%s\n' "$executable"
            return 0
        fi
        case "$remaining_path" in
            *:*) remaining_path=${remaining_path#*:};;
            *) return 1;;
        esac
    done
}
lookup() {
    if [ "${DNS_CHECKER_USE_PATH_NSLOOKUP:-0}" = 1 ]; then
        nslookup_path=$(path_nslookup) || return 127
        timeout "$dns_timeout" "$nslookup_path" "$@"
    elif command -v busybox >/dev/null 2>&1 && busybox nslookup --help 2>&1 | grep -q 'nslookup'; then
        timeout "$dns_timeout" busybox nslookup "$@"
    else timeout "$dns_timeout" nslookup "$@"; fi
}
parse_ips() {
    # Пропускаем адрес самого DNS; разбираем адреса только после Name.
    awk -v kind="$1" '
      /^Server:/ {answer=0; next}
      /^[[:space:]]*Name:/ {answer=1; next}
      answer && /^[[:space:]]*Address([[:space:]][0-9]+)?:/ {
        sub(/^[[:space:]]*Address([[:space:]][0-9]+)?:[[:space:]]*/, ""); split($0,a,/ +/); ip=a[1];
        if(kind=="A" && ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {n=split(ip,b,"."); ok=(n==4); for(i=1;i<=n;i++)if(b[i]>255)ok=0; if(ok)print ip}
        if(kind=="AAAA" && ip ~ /:/ && ip ~ /^[0-9a-fA-F:.]+$/) print ip
      }' | sort -u
}
round=0; previous="$tmp/previous"; : > "$previous"
tab=$(printf '\t'); wait_sec=$(((timeout_ms+999)/1000)); rc=1
while :; do
    round=$((round+1)); rows="$tmp/rows"; : > "$rows"; ipsfile="$tmp/ips"; : > "$ipsfile"
    printf '\n=== DNS Checker 5.0 / OpenWrt Lite / round %s ===\nDomain: %s | Group: %s | Type: %s\n' "$round" "$domain" "$group" "$kind"
    printf 'Только обычный DNS; транспорт выбирает nslookup; проверки последовательные.\n'
    while IFS="$tab" read -r g address name; do
        for k in $kinds; do
            attempt=0; status=ERROR; ips=''; raw=''
            while [ "$attempt" -lt "$tries" ]; do
                attempt=$((attempt+1)); ret=0
                if [ "$address" = SYSTEM ]; then raw=$(lookup "-type=$k" "$domain." 2>&1) || ret=$?; else raw=$(lookup "-type=$k" "$domain." "$address" 2>&1) || ret=$?; fi
                ips=$(printf '%s\n' "$raw" | parse_ips "$k")
                if printf '%s\n' "$raw" | grep -qi NXDOMAIN; then status=NXDOMAIN; ips=''; break
                elif [ "$ret" -eq 0 ] && [ -n "$ips" ]; then status=OK; break
                elif printf '%s\n' "$raw" | grep -Eqi 'SERVFAIL|REFUSED'; then status=$(printf '%s\n' "$raw" | grep -Eio 'SERVFAIL|REFUSED' | head -n 1 | tr 'a-z' 'A-Z'); ips=''; break
                elif [ "$ret" -eq 124 ] || [ "$ret" -eq 143 ] || printf '%s\n' "$raw" | grep -Eqi 'timed out|timeout|no servers could be reached'; then status=TIMEOUT; ips=''
                elif [ "$ret" -eq 0 ] || printf '%s\n' "$raw" | grep -Eqi 'no answer|no records'; then status=NO_RECORDS; ips=''; break
                else status=ERROR; ips=''; fi
            done
            values=$(printf '%s\n' "$ips" | awk 'NF{printf "%s%s",sep,$0;sep=","}')
            printf '%-16s %-21s %-5s %-12s %s\n' "$address" "$name" "$k" "$status" "${values:--}"
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$g" "$address" "$name" "$k" "$status" "${values:--}" >> "$rows"
            if [ -n "$ips" ]; then printf '%s\n' "$ips" >> "$ipsfile"; fi
        done
    done < "$catalog"
    if [ -s "$previous" ] && ! cmp -s "$previous" "$rows"; then printf '\nИЗМЕНЕНИЯ МОНИТОРИНГА (предыдущие → текущие, включая статусы)\n'; diff -u "$previous" "$rows" || :; fi
    cp "$rows" "$previous"
    sort -u "$ipsfile" > "$tmp/unique"; pingfile="$tmp/ping"; : > "$pingfile"
    if ! is_true "$no_ping"; then
        printf '\nICMP УНИКАЛЬНЫХ IP\n'
        while IFS= read -r address; do
            [ -n "$address" ] || continue
            ret=0
            if command -v busybox >/dev/null 2>&1; then
                case "$address" in *:*) result=$(timeout "$((count*(wait_sec+1)+2))" busybox ping6 -c "$count" -W "$wait_sec" "$address" 2>&1) || ret=$?;; *) result=$(timeout "$((count*(wait_sec+1)+2))" busybox ping -c "$count" -W "$wait_sec" "$address" 2>&1) || ret=$?;; esac
            else result=$(timeout "$((count*(wait_sec+1)+2))" ping -c "$count" -W "$wait_sec" "$address" 2>&1) || ret=$?; fi
            loss=$(printf '%s\n' "$result" | awk '/packet loss/{for(i=1;i<=NF;i++)if($i ~ /%$/){print $i; exit}}')
            if [ "$loss" = '0%' ]; then pstatus=OK; elif [ "$loss" = '100%' ] || [ "$ret" -eq 124 ] || [ "$ret" -eq 143 ]; then pstatus=FAIL; elif [ -n "$loss" ]; then pstatus=PARTIAL; else pstatus=ERROR; fi
            printf '%s\t%s\t%s\n' "$address" "$pstatus" "${loss:--}" | tee -a "$pingfile"
        done < "$tmp/unique"
    fi
    total=$(wc -l < "$rows" | tr -d ' '); ok=$(awk -F '\t' '$5=="OK"{n++}END{print n+0}' "$rows")
    printf '\nSummary: %s/%s positive DNS answers, %s unique IPs\n' "$ok" "$total" "$(wc -l < "$tmp/unique" | tr -d ' ')"
    if ! is_true "$no_save"; then
        mkdir -p "$output"; stamp=$(date -u +%Y%m%d-%H%M%S); report="$output/openwrt-$stamp-$$-$round.tsv"
        { printf 'Group\tDNS\tProvider\tType\tStatus\tIPs\n'; cat "$rows"; printf '\nIP\tPing\tLoss\n'; cat "$pingfile"; } > "$report"
        printf 'Report: %s\n' "$report"
    fi
    rc=1; [ "$ok" -gt 0 ] && rc=0
    if ! is_true "$watch" || { [ "$rounds" -gt 0 ] && [ "$round" -ge "$rounds" ]; }; then exit "$rc"; fi
    printf 'Следующая проверка через %s с. Ctrl+C для остановки.\n' "$interval"; sleep "$interval"
done
