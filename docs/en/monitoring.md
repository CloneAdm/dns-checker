# Network diagnostics and monitoring 6.0

[Russian guide](../ru/monitoring.md) · [English README](../../README.en.md)

## Start and configure

The normal launchers bootstrap uv, Python, the project environment and dependencies. Linux/macOS: `./check-dns.sh`; Windows: `.\check-dns.ps1`. prompt_toolkit is the default UI; `--tui --textual` selects experimental Textual. If dependency installation fails, consult the platform guide. Generate the genuine lockfile with `uv lock` when PyPI is accessible.

```bash
./check-dns.sh --full --network-full --type Both --ports 80,443
./check-dns.sh --public-ip --wan-ip 100.64.1.2
./check-dns.sh --trace --route --route-mode MTR
./check-dns.sh --http --http-url https://example.com --asn
```

Windows equivalents: `-Full -NetworkFull -Type Both -Ports '80,443'`, `-PublicIP -WanIP '100.64.1.2'`, `-Trace -Route -RouteMode MTR`, `-Http -HttpUrl 'https://example.com' -Asn`.

| JSON keys | Meaning |
|---|---|
| PublicIP, PublicIPv4URL, PublicIPv6URL, WANIPv4 | External address services and router WAN IPv4 |
| Trace, TraceBudget | Iterative root trace and seconds budget per record type |
| Route, RouteMode, RouteHops, RouteCycles, RouteBudget | Traceroute/MTR limits |
| HTTP, HTTPURLs, TLSWarnDays | HTTP/HTTPS URLs and certificate expiry warning |
| ASN, NetworkMaxIPs, NetworkTimeout | RIPEstat, address cap and network timeout |
| Interface, InterfaceFamily | Source address selection |
| SQLite, Database, RetentionDays | SQLite history path and retention (90 days by default) |
| AgentName, NetworkProfile, CollectorURL | Agent and profile labels and HTTPS collector URL |
| Telegram, LegacyTUI | Change notifications and fallback terminal UI |

`--no-save` disables reports, SQLite and report/Telegram delivery, but not explicitly enabled network measurements. Public IP services see your source IP, RIPEstat receives queried addresses, Telegram receives domain/profile/change details. Keep secrets out of Git, configuration and shell history.

## Interpretation

External addresses are measured using HTTPS separately for IPv4/IPv6. Enter the router's actual WAN IPv4, not the workstation's LAN address. RFC 6598 WAN space suggests CGNAT, private WAN suggests upstream NAT, and mismatched public IPs may indicate VPN, NAT or multiple links. These are observations, not proof of carrier configuration or inbound connectivity.

Root trace starts at [IANA root servers](https://www.iana.org/domains/root/servers), follows referrals, validates query matching and uses in-bailiwick glue or separate NS lookups. It is bounded and does not locally validate DNSSEC. Traceroute/MTR require native tools and permissions; intermediate nonresponses are not proof of destination loss. Windows tracert cannot bind an IPv4 source. HTTP reports the first response without redirects. HTTPS additionally opens a verified TLS connection and checks the certificate expiry; load-balanced endpoints may differ. Failed certificate verification is not bypassed. ASN/holder from [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) represents BGP origin, not necessarily the access ISP.

## Compare interfaces and VPN

```bash
./check-dns.sh --interfaces
./check-dns.sh --full --network-full --network-profile direct --sqlite
# Enable VPN yourself, then:
./check-dns.sh --full --network-full --network-profile vpn --sqlite
./check-dns.sh history --agent local
./check-dns.sh compare BEFORE_ID AFTER_ID
```

Add `--interface 'name' --interface-family 4` (or 6) for source-IP binding. Windows: `-Interface 'name' -InterfaceFamily 4`. DNS UDP/TCP/DoH/DoT, TCP checks, HTTP/TLS, public IP and trace support source-address binding; the operating system still chooses routes and may resolve hostnames through another interface. Bound ICMP is explicitly unsupported. The tool does not enable/disable VPN or modify routing. Use distinct network profile labels. Comparison reports DNS status/address/latency changes and other network measurements; it is not proof of VPN causality.

## Web dashboard and Prometheus

```bash
./check-dns.sh --sqlite --watch --watch-interval 60
# Separate terminal:
./check-dns.sh web
# http://127.0.0.1:8765
./check-dns.sh history --profile default
./check-dns.sh metrics
./check-dns.sh import-report reports/REPORT.json --agent old-pc --profile archive
```

Windows: `.\check-dns.ps1 -SQLite -Watch -WatchInterval 60`, `.\check-dns.ps1 -Action web`, `.\check-dns.ps1 -Action history -NetworkProfile default`, `.\check-dns.ps1 -Action compare -Left ID1 -Right ID2`. Use the same `--database`/`-Database` path for scanner and server. The browser dashboard filters reports, compares two runs and exposes `/api/v1/runs`, `/api/v1/runs/{id}` and `/metrics`. It never starts scans on remote requests. Loopback is the default. Prometheus sample: `prometheus.example.yml`; gauges cover the latest scan and up to 100 latest agent/profile pairs. Domains and addresses are not labels. SQLite uses WAL; back up with the SQLite backup API or stop all writers. Retention is applied by local scanners writing that database; a collector-only deployment needs its own retention maintenance.

## Telegram and agents

Create a Telegram bot and authorize it to send to the target chat. Set `DNS_CHECKER_TELEGRAM_TOKEN` and `DNS_CHECKER_TELEGRAM_CHAT_ID` using protected environment variables. Run `./check-dns.sh --sqlite --telegram --watch`. Notifications are sent for observed address-set changes between definitive DNS responses, not a single transient timeout. Delivery failures leave reports locally; automatic retry is not implemented.

A collector receives reports from separate machines. Each agent runs scheduled or continuous scans and sends JSON over HTTPS. No remote command execution. Configure `DNS_CHECKER_WEB_TOKEN` (read password, at least 24 characters) and `DNS_CHECKER_AGENT_TOKENS` (JSON object mapping names to unique tokens of at least 24 characters) on the collector. Each agent receives only its own `DNS_CHECKER_AGENT_TOKEN`. Use a trusted certificate and firewall.

```bash
./check-dns.sh web --host 0.0.0.0 --port 8765 --cert /secure/server.pem --key /secure/server.key
# On the agent:
./check-dns.sh --full --sqlite --agent-name pc --network-profile direct --collector https://collector.example:8765 --watch --watch-interval 60
```

HTTP Basic username is `checker`. Loopback may be unauthenticated for local use; require the read token behind a reverse proxy. Non-loopback binding requires a TLS certificate, key and strong read token. Report size is limited to 2 MB and repeated UUID uploads are idempotent. The collector trusts observations submitted by authorized agents; it does not prove their accuracy. Since 6.5, failed agent uploads remain in the SQLite outbox and are retried during subsequent cycles for the same collector. [Outbox guide](lab65.md#durable-agent-delivery). Lite routers still produce TSV reports; full agents require compatible Python environments.

Stored report comparison JSON: authenticated GET /api/v1/compare?left=UUID&right=UUID. Exactly one canonical UUID per parameter; same CLI and HTML comparison, same read role, no scan or mutation. 400 invalid or incompatible comparison, 404 missing report, 409 corrupt or bounded-size refusal. Maximum 2 MB per stored input and 8 MB compact JSON comparison.

DNS Checker does not register an MCP server. A future optional local read-only adapter, if separately approved, should map only existing authenticated report list/detail, comparison, and aggregate status/metrics projections with the same query bounds and errors. Require explicit opt-in, trusted local binding and scoped reader authority, and test JSON equality plus anonymous/agent/wrong-scope denial. Do not expose arbitrary DNS targets, live probes, ingestion, schedules, maintenance, raw credentials, or a public listener. No such adapter is enabled by this candidate.
