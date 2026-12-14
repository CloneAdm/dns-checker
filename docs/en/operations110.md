# DNS Checker 10.1–11.0

## 10.1.0

Independent schedule and foreground scan in TUI; shared status pane and F8 cancels both tasks.

## 10.2.0

Opt-in notify and collector flags in schedules; existing delivery queues and local persistence on failure.

## 10.3.0

Durable Telegram queue, retries to the original destination, atomic persistence with report UUID.

## 10.4.0

Incident OPEN ACK CLOSED lifecycle with audited transitions, local CLI management and history display.

## 10.5.0

Sample success statistics over 1 7 30 days, missing intervals, CLI and authenticated web endpoint.

## 10.6.0

Periodic SQLite backup and rotation of verified managed copies in a dedicated directory.

## 10.7.0

Standalone Router Lite agent with BusyBox jq curl, durable UUID spool and HTTPS acknowledgement.

## 10.8.0

Authenticated agent heartbeat, separate measurement freshness and agent status page.

## 10.9.0

Opt-in web schedule editor with separate write token, revision check and active-file locking.

## Upgrade and operations

Each no-Git archive is a complete cumulative snapshot. Stop running instances before overlaying the files; keep your local configuration, data and reports. Back up the SQLite database using `tools db-backup` before starting the new version. Additive tables are created on opening the database. Install dependencies with `uv sync --all-extras` if QUIC and DNSSEC are required. The lockfile must be generated on a machine with registry access.

- **10.1:** Run the schedule from the TUI while performing a foreground scan. The task status pane shows both managers. F8 cancels both; active operations finish within their timeouts. TUI schedule workers are capped at 16 in total and foreground scans at 16 when the schedule is active. Other laboratory and independent processes are not globally pooled.
- **10.2:** Add opt-in boolean fields `notify` and `collector` to a schedule job; they default to false. Existing local channel/collector settings apply. Example: `[{"name":"home","domain":"example.com","interval":60,"group":"Global","type":"A","transport":"Auto","icmp":true,"http":true,"ports":[443],"notify":false,"collector":false}]`. Run `uv run python check_dns.py tools schedule data/schedule.json --cycles 1 --parallel 2`. A delivery error does not discard the saved report.
- **10.3:** Enable Telegram in local settings and supply `DNS_CHECKER_TELEGRAM_TOKEN` and `DNS_CHECKER_TELEGRAM_CHAT_ID` privately. `tools telegram-status` and `tools telegram-retry` show and retry the durable queue. Retries target only the original token/chat hash. Telegram sendMessage is not idempotent: duplicate messages are possible if the response is lost. The UUID is included in the message; the message contains the domain and profile, not raw addresses or secrets. Version 11.0 honors API retry-after on manual retries.
- **10.4:** `tools incident-set RUN_ID DNS_NO_POSITIVE ACK --note "Reviewed"`, `tools incident-set RUN_ID DNS_NO_POSITIVE CLOSED`, `tools incident-history RUN_ID DNS_NO_POSITIVE`. OPEN reopens the incident. Operator closure is not proof of recovery; actions are retained with the incident and follow report retention.
- **10.5:** `tools availability example.com --agent local --profile default --days 7 --minimum 75 --interval 60`. Optional `--rules rules.example.json` evaluates up to 10,000 newest reports, with a truncation flag. Missing slots and unknown results remain separate. The sample ratio by reception time is not time-based contractual SLA. Web: `/availability?agent=local&profile=default&domain=example.com&days=7`.
- **10.6:** `tools db-maintain data/history.sqlite3 data/backups --keep 7 --every 86400 --cycles 1` (use `--cycles 0` for a foreground repeating task). A successful verified online backup precedes rotation. Only managed copies with the source-specific filename are candidates; unrelated/corrupt files are left alone. Keep this directory private. `RetentionDays` remains separate; restore into a new file using `tools db-restore`.
- **10.7:** On OpenWrt or Entware, manually install suitable jq, curl with TLS, CA certificates and BusyBox. Copy `router-agent.sh`, `router-report.jq`, `check-dns-openwrt.sh`, `config.json` and optional local config. Set `DNS_CHECKER_ROUTER_SPOOL` to an absolute private persistent writable directory, `DNS_CHECKER_AGENT_NAME`, `DNS_CHECKER_COLLECTOR_URL` to an HTTPS host (DNS/IPv4; no credentials/query/fragment), `DNS_CHECKER_AGENT_TOKEN` privately, optionally `DNS_CHECKER_NETWORK_PROFILE`. Run `sh router-agent.sh once example.com`, `sh router-agent.sh retry`, or `sh router-agent.sh loop example.com 300`. Verify certificates using trusted CA; there is no insecure switch. UUID and original destination remain stable. After a crash remove `.lock` only when the process is confirmed stopped. Version 11.0 stops new measurements when 1,000 reports are pending. This is a foreground shell agent, not an automatic firmware/package installer. Tested using Linux/BusyBox and a local real TLS exchange, not a physical router.
- **10.8:** `tools heartbeat --cycles 0 --interval 60` uses the configured collector and agent token. `tools agent-health --threshold 180`, `/agents`, `/api/v1/agents` show heartbeat and last received report independently; freshness is not proof of uptime. Router agent sends heartbeat at delivery. Run the Python heartbeat command alongside the schedule if desired.
- **10.9:** Optional local editor: set distinct `DNS_CHECKER_WEB_TOKEN` (24+ chars) and `DNS_CHECKER_SCHEDULE_TOKEN` (32+ chars) privately, then `uv run python check_dns.py web --schedule-file data/schedule.json`. Visit `http://127.0.0.1:8765/schedule`, authenticate as checker with read token, enter write token when saving. JSON PUT `/api/v1/schedule` requires read authorization, `X-DNS-Checker-Schedule-Token`, and `If-Match` revision from GET. Active schedules and stale revisions reject edits. The editor does not start tasks or execute commands. External binding requires TLS; restart the local scheduler to load changes.
- **11.0:** Operations center in TUI (search via Ctrl+P), `tools overview`, `/operations`, `/api/v1/operations`; view summary, sample availability, agent health, Telegram queue, incident transitions, backup rotation. Collector validates DNS counts, IPs, TTLs; invalid reports are rejected. Grafana has new queue and heartbeat-count metrics. Existing focus/navigation and classic theme are retained.

Unverified: native Windows/macOS, physical routers, actual browser and Grafana runtime, external Telegram/QUIC/DDR, portable executables, complete negative DNSSEC proof and authenticated automatic DDR switching. Textual remains experimental. There is no remote command execution, time-based SLA guarantee or automatic router package installation.

## 11.0.0

Unified TUI and web operations center, new metrics, stricter ingest validation, agent TLS test and bilingual documentation.
