#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python=${DNS_CHECKER_PYTHON:-python3}
if [[ -z ${DNS_CHECKER_PYTHON:-} && -x "$root/.venv/bin/python" ]]; then python="$root/.venv/bin/python"; fi
exec "$python" "$root/check_dns.py" "$@"
