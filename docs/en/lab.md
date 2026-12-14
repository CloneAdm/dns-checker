# Diagnostic laboratory — 6.4

[Russian (primary)](../ru/lab.md) · [README](../../README.en.md) · [Interface](interface.md)

## Diagnostic wizards

Open «Результаты и настройки → Мастер диагностики» (or Ctrl+P and search for «мастер»).

- **Router / DDNS:** enter the DDNS hostname, optional router DNS address and the WAN IPv4 shown by the router, not the computer's LAN address. Enables DNS transports, authoritative checks, anomaly detection, ICMP, public IP, DNS Trace, routes and SQLite.
- **VPN — direct / tunnel:** switch the VPN yourself, select the matching scenario and press F5. Use the same target and agent. Compare the direct and vpn reports in SQLite. The wizard does not control VPN state or prove a leak.
- **Website:** A/AAAA, supported transports, authoritative checks, TCP 80/443, ICMP, HTTP/TLS and pinned HTTPS with Host/SNI.

The wizard applies settings only after confirmation; F5 starts the scan. It does not change OS or router configuration. It enables local reports and SQLite, disables Telegram and collector delivery, and clears old expected IPs and HTTP URLs when the domain changes. Public IP lookup uses configured HTTPS services. F2 saves preferences locally.

## Resolver catalogue editor

Open «Редактор каталога DNS». Add, edit, enable, disable, delete or restore entries. Enter a name, IP or SYSTEM, group, optional DNS port, optional DoH URL, DoT hostname and DoT port. Empty DoH/DoT fields mean unsupported. The standard DNS port is 53 (or configured `Port`), DoT defaults to 853. TLS validation is preserved.

Example: Home DNS, `192.168.1.1`, Custom, other fields blank. Unique names and address/port/transport combinations are required, with up to 200 entries. Disabled rows are excluded from normal group selection. Explicit custom DNS addresses and bootstrap selections may still query those addresses. Lite launchers also skip disabled rows but do not support the advanced transports and custom ports.

F2 writes the edited catalogue to `config.local.json`, replacing the catalogue as a whole while leaving the public configuration unchanged. Restore and F2 remove that local override and use the shipped catalogue again. The last entry cannot be deleted; select another group if no enabled entries remain.

## DNS benchmark and historical chart

Scan, select a row in F9, open F11 or the right-click menu and choose «Бенчмарк задержек». Specify 2–30 repetitions per original or supported transport. The «Замеры» tab shows live progress, samples, positive answers, min, max, median and nearest-rank p95. F8 stops after the current query. F9 returns to the original table.

Requests run sequentially with the original scan settings. Latency is measured only for positive `OK` results, including DNS-operation overhead, retries and connection setup where applicable; it is not raw RTT. Caches are not cleared. Small-sample p95 may equal the maximum. The benchmark is an in-memory auxiliary measurement: it does not overwrite the report, store samples in SQLite, or send them to the collector.

Choose «График истории задержек» from the same menu to plot up to 100 recent stored reports for the same domain, agent, profile, interface, resolver name/address/port, record type and requested transport. Errors are separate from successful latency bars. Enable SQLite and run regular scans to build history.

## System DNS audit

Open «Аудит системных DNS» or use:

```powershell
.\check-dns.ps1 -SystemDnsAudit -ExpectedSystemDNS "10.0.0.1,10.0.0.2"
```

```bash
./check-dns.sh --system-dns-audit --expected-system-dns 10.0.0.1,10.0.0.2
```

Expected IPs are optional. `MATCH` means equal address sets, `DIFFERENT` means missing or extra addresses, and `INCONCLUSIVE` means insufficient configuration data. The audit reports dnspython's view of configured resolvers, not observed application DNS traffic. Stub resolvers, split DNS, browser DoH and VPN routing can differ. This is **not a complete DNS leak test**; authoritative observations or packet capture and an expected network policy are required for that.

## DNS64 / NAT64

Open «DNS64 / NAT64» or run `./check-dns.sh --dns64` / `.\check-dns.ps1 -Dns64`. The system resolver is queried for AAAA `ipv4only.arpa`, without requesting DNSSEC. Candidate prefixes /32, /40, /48, /56, /64 and /96 are extracted using the two embedded IPv4 markers according to RFC 7050 and RFC 6052. `BothMarkers` indicates both were found. `PREFIX_CANDIDATE` indicates possible DNS64 synthesis, `NOT_OBSERVED` a negative AAAA result without records, and `INCONCLUSIVE` other outcomes such as timeout. This does not establish reachability of a NAT64 gateway or the behaviour of other applications. References: [RFC 7050](https://www.rfc-editor.org/rfc/rfc7050), [RFC 6052](https://www.rfc-editor.org/rfc/rfc6052), [RFC 8880](https://www.rfc-editor.org/rfc/rfc8880).

## Themes

Choose «Цветовая тема»: classic (default), high contrast or amber. F2 saves `UITheme` locally. Layout, unified focus, keyboard and mouse remain unchanged. These lab panels are provided by the primary prompt_toolkit interface, not the experimental Textual interface or Router Lite.
