#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
mode=${1:-quick}
if command -v uv >/dev/null 2>&1; then uv_bin=$(command -v uv); else uv_bin="$root/.tools/uv/uv"; fi
[[ -x "$uv_bin" ]] || { echo 'uv not found' >&2; exit 2; }
exec "$uv_bin" run --no-project --python 3.13 python "$root/test_runner.py" "$mode"
