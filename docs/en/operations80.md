# Operations tools 8.0

[Русский](../ru/operations80.md) · [Home](../../README.en.md)

Use `uv run python check_dns.py tools …` or `./check-dns.sh tools …`; on Windows the wrapper accepts `-Action tools -ToolArgs @('command','argument')`. Commands use the local configuration or an explicit `--config` file. The existing keyboard/mouse focus and layout are preserved.

## DNSSEC and DDR

```powershell
uv sync --extra dnssec
uv run --extra dnssec python check_dns.py tools dnssec-chain example.com --root-ds "$RootDS" --resolver 1.1.1.1
uv run python check_dns.py tools ddr --resolver 1.1.1.1
```

Supply an independently trusted current root DS from [IANA](https://www.iana.org/dnssec/files) ([RFC 9718](https://www.rfc-editor.org/rfc/rfc9718.html)); repeat `--root-ds` for multiple trusted rollover anchors. The application does not fetch or refresh anchors automatically. Positive signed RRsets, DNSKEY and DS links are validated up to the root, using the chosen recursive resolver to obtain records. AD is not trusted. Negative NSEC/NSEC3 proofs, unsigned delegations and CNAME chains are not validated. Missing data is inconclusive, not valid. Limits: 40 requests, depth 16, 60-second budget checked between requests. DDR queries `_dns.resolver.arpa. SVCB` ([RFC 9462](https://www.rfc-editor.org/rfc/rfc9462.html)) and reports unverified candidates, not authenticated designations; no IP SAN validation, AliasMode following or automatic DNS changes. Both tools are in the TUI extended laboratory.

## DNS Leak TCP

```powershell
uv run python check_dns.py tools leak-token probe.example.com
uv run python check_dns.py tools leak-tcp probe.example.com --nonce "$Nonce" --port 5353 --seconds 60
```

Loopback-only experimental TCP listener; one DNS message per connection, no recursion, at most 100 connections and 180 seconds. This tests local exchange, not a public DNS leak service. Actual observation of recursive sources requires a controlled delegated zone and a full authoritative server. The earlier UDP listener is separate. Observation is not proof of VPN routing.

## Route history

```powershell
.\check-dns.ps1 -Route -SQLite
uv run python check_dns.py tools route-compare "$LeftId" "$RightId"
```

`Network.Routes[].Hops` records visible hop IPs, observed RTTs and MTR loss. Older raw outputs are parsed on demand. Compare reports for the same domain, destination IP and tool, using the regular history comparison or `route-compare`. Unknown hops are not proof of packet loss; `<1 ms` is not treated as an exact RTT. Route differences do not establish causation.

## Scheduler

Copy `schedule.example.json` to `data/schedule.json` and edit it:

```powershell
uv run python check_dns.py tools schedule data/schedule.json --cycles 1
uv run python check_dns.py tools schedule data/schedule.json --cycles 0
```

Up to 20 named jobs with domain, interval (30–86400 seconds), group, record type and transport. Zero cycles means until Ctrl+C. Jobs run sequentially with parallel resolver requests inside a job; intervals start after completion. DNS-only reports are saved in SQLite under the job name as profile, without ping, external IP services, notifications or collector delivery. This explicit command writes history even though the auxiliary config loader defaults to no-save. Schedule state is not persisted across process restarts. Events go to stderr; final JSON to stdout. Individual job errors are counted without stopping other jobs. Use the OS scheduler for a background service.

## Webhook

Set `DNS_CHECKER_WEBHOOK_URL` (HTTPS) and `DNS_CHECKER_WEBHOOK_SECRET` (random secret at least 32 characters) in the environment. Run `./check-dns.sh --webhook --watch`, `.\check-dns.ps1 -Webhook -Watch`, or enable the TUI switch. SQLite is enabled; only confirmed IP changes trigger notification. The payload includes aggregate counts, not domains or IPs. `X-DNS-Checker-Signature` is `sha256=` plus HMAC-SHA256 of `timestamp + '.' + raw_body`; `X-DNS-Checker-Timestamp` is Unix seconds. Receivers must check signatures in constant time, enforce freshness and replay protection. No notification retry queue; redirects are disabled. Secrets are not stored in the config or reports.

## Grafana

Start `web`, configure Prometheus using `prometheus.example.yml`, then import `grafana/dashboard.json` and select the data source. Six panels cover positive answer ratio, measurement age, pending reports and their age, stored reports and unique IPs. Profile metrics use the latest agent/profile, not domain; use unique job profiles. For an authenticated server configure Basic Auth with a password file in Prometheus. Do not expose metrics without authorization. Grafana and Prometheus are not bundled or automatically installed.

## Router Lite: OpenWrt and KeeneticOS

Copy an existing TSV from Router Lite to the computer:

```powershell
uv run python check_dns.py tools router-import router.tsv --domain example.com --agent home-router
```

Specify the actual domain manually because the legacy TSV does not contain it. The importer validates IPs, record types and statuses. Unknown TTL/latency stays null; the `RouterLite` transport is not treated as equivalent to UDP. SQLite receipt time is import time, not measurement time. This is manual import, not a router-side delivery agent. Entware remains experimental; no firmware changes.

## Portable builds

Run the manual GitHub Actions workflow **Автономные сборки (ручной запуск)**. It runs tests, builds PyInstaller onedir packages for Windows/Linux/macOS and smoke-tests version, resolver list and tools help. Download the whole artifact folder, including config.json and libraries, not only the executable. Native ping/traceroute/MTR are still required for corresponding features. The workflow is prepared but not executed in the development environment; there are no verified binaries in this release.
