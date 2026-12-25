# Runtime storage (Python 32.0.21)
By default bundled config.json and static assets remain read-only in the
application source. Runtime directories are created lazily on actual writes:
Windows %LOCALAPPDATA%/ZEON/DNS-Checker/{config,state,data,cache}
(fallback user AppData/Local); Linux XDG_CONFIG_HOME, XDG_STATE_HOME,
XDG_DATA_HOME, XDG_CACHE_HOME each with zeon/dns-checker (standard home
fallbacks); macOS ~/Library/Application Support/ZEON/DNS-Checker for
config/state/data and ~/Library/Caches/ZEON/DNS-Checker for cache.
config/config.local.json (Linux app config directory directly), state/
history.sqlite3 and schedule.json, data/reports and private backup/snapshot
paths, cache reserved. Absolute custom Database/OutputDir remain explicit;
relative custom DB is state-relative, relative reports data-relative.
Portable mode keeps exact old source-relative paths (config.local.json,
data/history.sqlite3, data/schedule.json and reports). Cache unused currently.

`python check_dns.py --runtime-info` prints only local path families,
fixed-category presence/absence, destination presence and requires_choice,
without inspecting private contents or copying anything. If legacy source
config/data/reports are present, default mode refuses to start with them
silently ignored. Choose `--portable` (continue existing data) or explicitly
`--runtime-root /absolute/other-directory` (separate deployment, no migration).
Environment DNS_CHECKER_PORTABLE=1 or DNS_CHECKER_RUNTIME_ROOT also supported;
explicit CLI selection takes priority. Runtime-root cannot be inside the
source. Relative traversal is disallowed outside portable mode.

Before any manual migration, stop all writers, back up existing settings,
SQLite (including WAL/SHM as appropriate), reports and schedule, inspect
destination conflicts, copy only deliberately selected files, verify
database and check UI/CLI on exact selected paths, and retain originals until
independent acceptance. This preview does not perform migration. No hidden
copy, overwrite, merge, deletion or auto-switch. Do not put a private
runtime root inside a source archive. Explicit external --config is the
override and explicit save target; a bundled-source config may be read,
but writes go to the selected local override instead. Nested UI validation
does not replace the persistent save target with a temporary file.

Examples:
- python check_dns.py --portable --list
- python check_dns.py --runtime-root /absolute/private/dns --runtime-info
- python check_dns.py history --runtime-root /absolute/private/dns
- python check_dns.py tools --portable doctor
- check-dns.ps1 -RuntimeInfo / -Portable / -RuntimeRoot (Python wrapper).

Existing Docker image sets explicit portable mode to preserve /app/data
and /app/reports volumes. Native standalone PowerShell and router-lite
scripts retain their independent legacy contracts, unchanged; not the
Python runtime mode. Bootstrap uv developer dependency environment is
separate from app data; a preprepared DNS_CHECKER_PYTHON may run on
read-only source. No native rollout or actual old-data migration is claimed.

In `--runtime-info`, `paths` are selected-mode defaults
(`paths_scope=mode_defaults_not_effective_config`), not the effective
overlay settings. `selected_config_save_target` is the planned settings
write target; `effective_database` and `effective_reports` remain null
because the overlay contents are not read. F1 in Textual and primary
TUI shows the applied mode and settings/SQLite/report targets without
diagnostics or migration. Plain-menu save confirmation shows the full
path. A target is not evidence of file existence or actual writing.
