# DNS Checker 10.0 operations

Run commands from the project directory. TUI: Additional laboratory → Operations. Keep `data/`, local configuration, tokens, and backups private.

## Scheduling

Use 1–20 tasks in `data/schedule.json`; see `schedule.example.json`.

```json
[{"name":"site","domain":"example.com","interval":300,"group":"Global","type":"A","transport":"Auto","icmp":true,"http":true,"ports":[443]}]
```

```sh
uv run python check_dns.py tools schedule data/schedule.json --cycles 1 --parallel 2
```

`--cycles 0` runs continuously; `--parallel 1` is the default, with up to 4 independent tasks. No overlapping cycles for the same task. The delay begins after completion; the parallel DNS worker budget is 32. Opt-in ICMP/TCP probes cover up to four distinct IPs and eight ports; `http` probes HTTPS with certificate verification using normal OS resolution. Results are stored in SQLite. Scheduling does not automatically send notifications or deliver reports to a collector. The TUI editor supports these options. F8 stops new work; active calls are bounded by their timeouts.

## Webhook queue

Enable ordinary monitoring with `--webhook --watch --sqlite`. Configure `DNS_CHECKER_WEBHOOK_URL` (HTTPS) and `DNS_CHECKER_WEBHOOK_SECRET` (at least 32 characters) in the environment. Comparable confirmed DNS changes are queued transactionally with reports. The database stores a destination hash, not the URL or secret. Changing URL does not redirect queued events. Retries use a stable UUID; consumers must deduplicate `Idempotency-Key` and verify HMAC-SHA256 over `timestamp + '.' + body`, time freshness, and UUID. Schema 2 adds the UUID `id` to aggregates; check receiver compatibility. HTTP 2xx acknowledges delivery, not processing. Telegram still uses the previous non-queued mechanism. Pending entries are protected from normal history pruning.

```sh
uv run python check_dns.py tools notification-status
uv run python check_dns.py tools notification-retry
```

Retry uses the configured agent name and original URL. Up to 3 automatic attempts per scan, 10 per manual retry; backoff 5–3600 s.

## Web UI

`/live` shows the latest 20 runs. `/api/v1/live?samples=1&interval=2` provides SSE. Up to 8 concurrent streams per process; 60 snapshots per connection, browser reconnects. This is snapshot polling, not streaming individual DNS queries. Existing authentication and external TLS requirements remain. `/routes/{id}` shows expandable observed TTL hops, not geographic routes or proof of packet loss.

## VPN/network snapshots

Create `data/` if needed. Run before and after manually switching VPN; new files only:

```sh
uv run python check_dns.py tools network-snapshot data/before.json
uv run python check_dns.py tools network-snapshot data/after.json
uv run python check_dns.py tools network-diff data/before.json data/after.json
```

Snapshots contain private interface addresses, DNS and default routes. Differences do not prove actual packet paths or DNS leaks. No network settings are changed.

## SQLite backup

For databases from 9.0 onwards. Online backup copies committed WAL transactions, then checks integrity and foreign keys. Existing destination files are never overwritten.

```sh
uv run python check_dns.py tools db-check data/history.sqlite3
uv run python check_dns.py tools db-backup data/history.sqlite3 data/backup.sqlite3
uv run python check_dns.py tools db-restore data/backup.sqlite3 data/restored.sqlite3
```

Restore only to a new file. Stop monitoring and switch local `Database` after checking the restored file. Backups include full private reports and queues. Do not run restored and original queues simultaneously with the same agent. An interrupted backup file may be incomplete; verify or remove it before retrying.

## Router Lite relay

Copy TSV from your OpenWrt/KeeneticOS router to a trusted computer. Create a UUID once per measurement and reuse it for retries. Provide the actual domain and authorized agent name.

```sh
uv run python check_dns.py tools router-relay router.tsv --domain example.com --agent home-router --id YOUR_UUID --collector https://collector.example:8765
./check-dns.sh --retry-outbox --agent-name home-router --collector https://collector.example:8765
```

Delivery requires `DNS_CHECKER_AGENT_TOKEN`. This is a workstation relay, not automatic router installation or remote control. Never redirect pending records to a different collector.

## Report rules

Use `rules.example.json` as a template: `dns-min-percent`, `tcp-open`, `http-status`, `icmp-positive`. Evaluate existing reports only; missing observations yield UNKNOWN. TCP/HTTP require all observed results to match; ICMP uses OK/PARTIAL/FAIL observations. No arbitrary code, shell commands or new network probes.

```sh
uv run python check_dns.py tools rules-check reports/REPORT.json rules.example.json
```

Exit codes: 0 PASS, 1 FAIL/UNKNOWN, 2 input error. Keep private rules in `data/`.

## Limits

The primary TUI is prompt_toolkit; only one top-level measurement task runs at a time. Independent scheduled jobs may run concurrently within it. Native Windows/macOS execution, physical routers, external Webhook delivery, and browser SSE require target environment verification. No dependency changes in 10.0.
