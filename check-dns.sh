#!/usr/bin/env bash
# Автоматическая подготовка окружения без sudo и изменения профиля оболочки.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ -n ${DNS_CHECKER_PYTHON:-} ]]; then exec "$DNS_CHECKER_PYTHON" "$root/check_dns.py" "$@"; fi
if ! command -v ping >/dev/null 2>&1; then echo "Предупреждение: ping не найден; ICMP будет недоступен. См. docs/ru/linux.md." >&2; fi
local_uv="$root/.tools/uv/uv"
if command -v uv >/dev/null 2>&1; then uv_bin=$(command -v uv)
elif [[ -x "$local_uv" ]]; then uv_bin="$local_uv"
else
  [[ ${DNS_CHECKER_OFFLINE:-0} != 1 ]] || { echo 'uv не найден; автономный режим.' >&2; exit 2; }
  command -v curl >/dev/null || { echo 'Установите curl и повторите запуск.' >&2; exit 2; }
  mkdir -p "$root/.tools/uv"
  installer=$(mktemp); trap 'rm -f "$installer"' EXIT
  echo 'Подготовка: установка uv с официального сайта Astral…' >&2
  curl --proto '=https' --tlsv1.2 -fsSL https://astral.sh/uv/install.sh -o "$installer"
  UV_UNMANAGED_INSTALL="$root/.tools/uv" sh "$installer"
  rm -f "$installer"; trap - EXIT
  uv_bin="$local_uv"
fi
"$uv_bin" --version >&2
cd "$root"
if [[ ${DNS_CHECKER_OFFLINE:-0} == 1 ]]; then
  exec "$uv_bin" run --offline --no-dev python "$root/check_dns.py" "$@"
elif [[ -f uv.lock ]]; then
  exec "$uv_bin" run --locked --no-dev python "$root/check_dns.py" "$@"
else
  exec "$uv_bin" run --no-dev python "$root/check_dns.py" "$@"
fi
