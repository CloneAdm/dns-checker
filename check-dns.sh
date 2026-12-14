#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ -n ${DNS_CHECKER_PYTHON:-} ]]; then
  exec "$DNS_CHECKER_PYTHON" "$root/check_dns.py" "$@"
elif command -v uv >/dev/null 2>&1; then
  exec uv run --project "$root" --no-dev python "$root/check_dns.py" "$@"
elif [[ -x "$root/.venv/bin/python" ]]; then
  exec "$root/.venv/bin/python" "$root/check_dns.py" "$@"
else
  exec python3 "$root/check_dns.py" "$@"
fi
