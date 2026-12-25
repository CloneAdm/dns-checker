# DNS Checker 32.0.21

Since 32.0.21, Python runtime data defaults outside source. Before the
first run after upgrading use `python check_dns.py --runtime-info`.
See [runtime paths and migration preview](docs/en/runtime-paths.md).

[Isolated testing and CI](docs/en/testing.md)

**Windows:** `uv lock`, `uv sync --locked --all-extras`, `uv run --locked --all-extras pytest -q`.
Start: `.\check-dns.ps1 -Tui`, alternate Textual: `.\check-dns.ps1 -Textual`. If the full-screen display is not visible, stop with Ctrl+C and use `.\check-dns.ps1 -PlainTui` (or `uv run --locked --all-extras python check_dns.py --plain-tui`). The line menu waits for an explicit scan command.
Do not publish the release tag until Windows/Linux/macOS checks and a real terminal smoke test pass.

[Stabilization 31.1–32.0](docs/en/stability32.md)

[Stabilization 30.1–31.0](docs/en/stability31.md)

[Stabilization 29.1–30.0](docs/en/stability30.md)

[Stabilization 28.1–29.0](docs/en/stability29.md)

[Changes 27.1–28.0](docs/en/stability28.md)

[Changes 26.1–27.0](docs/en/stability27.md)

[Russian README (primary)](README.md) · [Changelog (Russian)](CHANGELOG.md)

A cross-platform DNS, DDNS and network diagnostics utility with a Russian-first full-screen terminal dashboard. Arrow keys, Tab, mouse and dialogs are supported. The Lite variant targets routers with BusyBox.

## Quick start

Windows: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1`.
Linux/macOS: `bash ./check-dns.sh`.

The launchers locate uv or download Astral's official HTTPS installer to install uv under `.tools/uv`, without elevation or changing the shell profile. `uv run` creates the project environment, obtains Python if necessary, and synchronizes dependencies. Internet access and a writable project directory are required on first launch; Unix requires curl. Existing `uv.lock` is respected with `--locked`. Set `DNS_CHECKER_OFFLINE=1` to prohibit bootstrap downloads, or `DNS_CHECKER_PYTHON` to an existing Python interpreter with dependencies installed.

## Controls

The default full-screen prompt_toolkit UI includes colored values, highlighted focus, grouped settings, logs, summaries, response groups, a filterable DNS table, and contextual help. Tab/Shift+Tab, arrows, mouse, and exit confirmation are supported. A UTF-8 terminal of at least 120×32 is recommended. Experimental Textual: `--tui --textual` (Windows: `-Tui -Textual`). `--legacy-tui` explicitly chooses the main UI. Without a TTY, the CLI runs. SQLite history and profile comparison remain available via CLI and web dashboard.

[Keyboard and DNS discrepancy guide](docs/en/interface.md).

**New in 10.0:** [monitoring operations](docs/en/operations100.md) — parallel DNS/ICMP/TCP/HTTPS schedules, Webhook retries, live SSE, observed routes, network snapshot comparison, SQLite backup, TSV relay, and declarative report rules.

**New in 9.0:** [monitoring operations](docs/en/operations90.md) — UI model and background tasks, cooperative cancellation, schedule editor, web auto-refresh, DNS events, startup templates, local network inventory and resolver catalog audit.

**New in 8.0:** [operations tools](docs/en/operations80.md) — positive root-anchored DNSSEC chain, DDR discovery, local TCP observation, route history, scheduler, signed webhook, Grafana, Router Lite import and a portable-build workflow.

**New in 7.0:** [extended laboratory](docs/en/lab70.md) — DNS batch, experimental DoQ/HTTP3, DS-anchored signature validation, PMTU search, controlled DNS observation, agent matrix, web charts, anonymous support ZIP and draggable panel divider.

**New in 6.5:** [extended laboratory](docs/en/lab65.md) — 12 DNS record types, IPv4 DF/MTU probing, LAN/WAN TCP comparison, and a durable agent delivery outbox with UUID acknowledgement. Available in the primary TUI and CLI. The main A/AAAA report is unchanged.

**New in 6.4:** [diagnostic laboratory](docs/en/lab.md) — router, VPN and website wizards, catalogue editing, repeated DNS benchmark, SQLite latency history, system DNS audit, DNS64/NAT64 and three themes. F11 opens selected-row actions; F8 stops the benchmark after the current query. The primary interface and unified focus are preserved.

## Version 6.3

- **F12** expands the workspace; press again to restore the menu and statistics. Tab/Shift+Tab restore the normal layout and continue the shared focus cycle. The compact dark theme and Ctrl+Left/Right resizing remain unchanged.
- Separate ICMP, TCP, HTTP, TLS, Network and Retry tabs. Unperformed checks are not treated as failures; the Network tab shows the complete additional measurements as JSON.
- **F11** or right-click (if forwarded by the terminal) opens row actions. Ctrl+R repeats the original transport; Ctrl+T checks every available transport for the selected resolver. The original scan settings, hostname, source interface and DNS port are retained; retry output is separate and does not modify the report or history. Retrying is disabled during a main scan.
- Ctrl+Y copies addresses with the system clipboard (`clip.exe`, `pbcopy`, `wl-copy`, `xclip`, `xsel`); if unavailable, use F11 to view the internal buffer. Ctrl+E exports the selected row to a new CSV under `reports/` with formula-injection protection.
- Save/load up to 50 named diagnostic profiles from the menu. F2 persists them in ignored `config.local.json`. Profiles do not store secrets, collector/Telegram settings or the database path. Loading validates settings but does not start a scan or change network routing.
- SQLite history and report comparison from the menu: select from the latest 100 reports for the current domain, across agents and network profiles. View the full report or comparison without replacing the current scan result.

## Version 6.2

The compact dark `prompt_toolkit` interface remains the default. Mouse clicks and wheel scrolling transfer keyboard focus to the same panel. Tab/Shift+Tab cycle from that panel. Manual log scrolling pauses follow mode; End resumes it and Ctrl+L toggles it. The scrollbar is interactive as well.

- Click section headers or use Left/Right to collapse/expand them. Ctrl+Left/Right adjusts menu width; Ctrl+P searches settings by name or key.
- F9 opens a selectable DNS table with a fixed header and clickable column sorting. Enter opens DNS query details; Escape returns to the table. Ctrl+F filters after a run.
- Live answer groups, elapsed time, median and p95 successful DNS latency appear during the run. Pending ICMP is not displayed as a failure.
- Ctrl+D toggles the current domain as a favorite. Recent domains are collected when a scan starts. F2 saves these lists only to the ignored `config.local.json`.
- For an existing repository, overlay the public ZIP **without `.git`** onto the working copy. Keep the repository metadata, local settings and reports. Review the diff, test, commit and push normally.

## Version 6.1

- Answer groups by record type, status, and IP set (TTL/order ignored), with unknown answers counted separately. Cross-resolver comparison and transport comparison are distinct. Shares are calculated among definitive answers for each record type.
- Unperformed checks and missing history baselines are explicit. DNS timing uses `perf_counter` and millisecond values with three decimals; actual accuracy is platform-dependent.
- `--pinned-https` / `-PinnedHttps` checks HEAD `/` on each resolved IP, port 443, with the original hostname as Host/SNI and mandatory certificate validation. Limited by `NetworkMaxIPs` (default 4). HTTP errors do not imply TCP/TLS failure. No automatic redirect or page-body download.

```bash
./check-dns.sh --domain example.com --full --ports 443 --pinned-https
```

## Version 6.0

Public IPv4/IPv6, CGNAT assessment, iterative root DNS trace, traceroute/MTR, HTTP/TLS checks, source-address binding, ASN lookup, SQLite history, profile comparison, Telegram, Prometheus, a browser dashboard and authenticated distributed reporting agents.

```bash
./check-dns.sh --full --network-full --type Both --ports 443,80
./check-dns.sh --interfaces
./check-dns.sh web
```

Windows: `.\check-dns.ps1 -Full -NetworkFull -Type Both -Ports '443,80'`; `.\check-dns.ps1 -Action web`.
See the [monitoring and agents guide](docs/en/monitoring.md) ([Russian](docs/ru/monitoring.md)). Additional network services are opt-in; `--full` is the DNS preset, `--network-full` enables the extra network checks.

## CLI

```bash
./check-dns.sh --help
./check-dns.sh --list --group RU
./check-dns.sh --domain example.com --full --type Both --ports 443,80
./check-dns.sh --watch --watch-interval 60 --watch-rounds 0
```

Windows: ` .\check-dns.ps1 -Domain example.com -Full -Type Both -Ports '443,80'`.
Without arguments, an interactive terminal opens the dashboard; a noninteractive terminal runs a scan. `--run` skips the UI; `--tui` requires a TTY.

`config.json` contains the resolver catalog and defaults. Ignored `config.local.json` overrides individual keys; CLI wins. Copy `config.local.example.json` to `config.local.json` and set your domain. The JSON schema and status codes remain compatible. See the [Russian configuration reference](README.md#cli-и-конфигурация) and platform guides. Reports include TXT/CSV/JSON/offline HTML; history compares corresponding DNS queries. DoH/DoT require catalog endpoints and validate TLS. The .invalid canary and transport discrepancies are signals, not proof of interception. Authoritative checks use a configurable recursive bootstrap; `--trace` is a separate iterative root trace. AD does not mean local DNSSEC validation. ICMP failure is not proof of service failure. TCP connections are opt-in. Codes: 0 positive DNS response, 1 none, 2 error, 3 expected mismatch if enabled, 4 change if enabled, 130 interrupted CLI.

| Platform | English | Russian |
|---|---|---|
| Windows | [Guide](docs/en/windows.md) | [RU](docs/ru/windows.md) |
| Linux | [Guide](docs/en/linux.md) | [RU](docs/ru/linux.md) |
| macOS | [Guide](docs/en/macos.md) | [RU](docs/ru/macos.md) |
| Docker | [Guide](docs/en/docker.md) | [RU](docs/ru/docker.md) |
| OpenWrt / BusyBox | [Guide](docs/en/openwrt.md) | [RU](docs/ru/openwrt.md) |
| KeeneticOS / Entware | [Guide](docs/en/keenetic.md) | [RU](docs/ru/keenetic.md) |

Development: `uv lock`, `uv sync --locked`, `uv run --locked pytest -v`. Private configuration, local tooling, reports and virtual environments are ignored. The previous Git commits are preserved. Inspired by [Trippy](https://trippy.rs/), [btop](https://github.com/aristocratos/btop), and [Doggo](https://doggo.mrkaran.dev/docs/), with independently implemented code. No license selected yet.

### 10.1.0

Independent schedule and foreground scan in TUI; shared status pane and F8 cancels both tasks. [10.1–11.0 guide](docs/en/operations110.md).

### 10.2.0

Opt-in notify and collector flags in schedules; existing delivery queues and local persistence on failure. [10.1–11.0 guide](docs/en/operations110.md).

### 10.3.0

Durable Telegram queue, retries to the original destination, atomic persistence with report UUID. [10.1–11.0 guide](docs/en/operations110.md).

### 10.4.0

Incident OPEN ACK CLOSED lifecycle with audited transitions, local CLI management and history display. [10.1–11.0 guide](docs/en/operations110.md).

### 10.5.0

Sample success statistics over 1 7 30 days, missing intervals, CLI and authenticated web endpoint. [10.1–11.0 guide](docs/en/operations110.md).

### 10.6.0

Periodic SQLite backup and rotation of verified managed copies in a dedicated directory. [10.1–11.0 guide](docs/en/operations110.md).

### 10.7.0

Standalone Router Lite agent with BusyBox jq curl, durable UUID spool and HTTPS acknowledgement. [10.1–11.0 guide](docs/en/operations110.md).

### 10.8.0

Authenticated agent heartbeat, separate measurement freshness and agent status page. [10.1–11.0 guide](docs/en/operations110.md).

### 10.9.0

Opt-in web schedule editor with separate write token, revision check and active-file locking. [10.1–11.0 guide](docs/en/operations110.md).

### 11.0.0

Unified TUI and web operations center, new metrics, stricter ingest validation, agent TLS test and bilingual documentation. [10.1–11.0 guide](docs/en/operations110.md).

### 11.1.0

Offline doctor for dependencies, utilities and configuration, without secrets. Command: tools doctor. [Guide](docs/en/stability12.md).

### 11.2.0

Strict external JSON, duplicate and nonfinite rejection, bounded depth and ingest concurrency, validated DNS latency. [Guide](docs/en/stability12.md).

### 11.3.0

DDR TLS verification against original resolver IP, hostname, chain, IP SAN and ALPN; tools ddr-verify. [Guide](docs/en/stability12.md).

### 11.4.0

DNSSEC exact NODATA with NSEC/NSEC3 without opt-out, reject unproven wildcard expansion. tools dnssec-chain --negative. [Guide](docs/en/stability12.md).

### 11.5.0

DNSSEC signed CNAME chains with per-zone validation, loop protection and bounded depth. [Guide](docs/en/stability12.md).

### 11.6.0

Correct DoH/DoQ/HTTP3 ports, no implicit transport changes, real local DoH and DoT TLS tests. [Guide](docs/en/stability12.md).

### 11.7.0

Import DNS leak observations from an owned BIND zone, exact nonce filtering; tools leak-log. [Guide](docs/en/stability12.md).

### 11.8.0

Atomic publication of verified SQLite backup without overwrite, history consistency audit and SQLite error handling. tools db-audit. [Guide](docs/en/stability12.md).

### 11.9.0

Browser DOM safety test, malformed SSE handling, mandatory Chromium integration test in CI (local HTTP blocked by browser policy). [Guide](docs/en/stability12.md).

### 12.0.0

TUI integration, conservative NSEC/NSEC3 NXDOMAIN, QUIC smoke tests for CI, portable builds with lock and documentation. [Guide](docs/en/stability12.md).

### 12.1.0

Strict local JSON, duplicate keys, depth and read limits.

### 12.2.0

Validate auxiliary external report sections: ICMP, TCP, HTTP and routes.

### 12.3.0

Order-independent UUID idempotency and rejection of duplicate query identities.

### 12.4.0

Guard all three delivery queues against stale attempt results.

### 12.5.0

Three-valued rule evaluation: missing measurements remain UNKNOWN.

### 12.6.0

Consistent availability snapshot, UTC normalization and validation even with empty history.

### 12.7.0

Backup rotation counts only healthy copies and preserves the new backup despite clock changes.

### 12.8.0

DDR: enforce a global candidate limit and reject unsupported protocol offers.

### 12.9.0

DNSSEC: reject ambiguous RRsets and bound denial-of-existence proofs.

[Stabilization guide 12.1–13.0](docs/en/stability13.md).

### 13.0.0

Safe historical comparison without losing new reports, consistent agent matrix snapshot and documentation.

### 13.1.0

Strict DNS answer parsing: reject conflicting RRsets, CNAMEs and loops.

### 13.2.0

Scheduled rules report UNKNOWN for incomplete IP coverage.

### 13.3.0

Strict network snapshot import and rejection of ambiguous interface names.

### 13.4.0

Heartbeat uses a consistent snapshot and treats invalid/future timestamps as unknown.

### 13.5.0

SQLite audit checks strict JSON and actual query counts in one snapshot.

### 13.6.0

Availability counts corrupt historical payloads as UNKNOWN instead of aborting.

### 13.7.0

Web editor can clear the last job while enforcing revision and lock checks.

### 13.8.0

DNSSEC NODATA rejects conflicting denial RRsets and wildcard names.

### 13.9.0

Strict DoQ/HTTP3 TLS name, URI and port validation before network access.

### 14.0.0

Atomic support ZIP publication, checksum validation and final documentation.

Positive DNSSEC DNAME redirection: validate the DNAME signature and synthesized CNAME (RFC 6672).

### 14.1.0

Corrupt previous JSON does not prevent saving a new measurement.

### 14.2.0

Reject lone Unicode surrogates; use strict bounded JSON for support and leak imports.

### 14.3.0

Positive wildcard DNSSEC with signed NSEC and explicit closest encloser.

### 14.4.0

Positive wildcard DNSSEC with NSEC3 without opt-out; strict hashes and signatures.

### 14.5.0

Import current root DS records from local XML pinned by independently trusted SHA256; no automatic trust.

### 14.6.0

DDR: real DNS transaction on the same verified DoT connection; no OS DNS changes.

### 14.7.0

Conservative wildcard NODATA with a signed exact wildcard and next-closer denial.

### 14.8.0

CI fails if required QUIC, DNSSEC, DoT or browser integration tests are missing or skipped.

### 14.9.0

Coverage excludes malformed or incompatible timestamps and reports them separately.

### 15.0.0

Inspect public ZIP without extraction: SHA256, version and paths; RU/EN stabilization guide.

### 15.1.0

ZIP verifier rejects file/directory collisions, Unicode collisions, special files and encrypted members.

### 15.2.0

NXDOMAIN rejects conflicting proofs and existing descendants.

### 15.3.0

DNSSEC validates a terminal denial after signed CNAME/DNAME redirection.

### 15.4.0

Exact NSEC3 NODATA permits opt-out on the matched owner, not on covering proofs or delegations.

### 15.5.0

DDR performs a real DoH POST in the same authenticated HTTP/2 connection.

### 15.6.0

Import root XML with a detached CMS signature and pinned CA bundle; no automatic trust changes.

### 15.7.0

TUI exposes root anchor source selection and authenticated DDR DNS transactions.

### 15.8.0

SQLite inspection uses a consistent read-only snapshot and disables trusted schemas.

### 15.9.0

ZIP digest and contents are checked from one snapshot; Windows names are restricted.

[Stability 16.0 / Стабилизация 16.0](docs/en/stability16.md)

### 16.0.0

Expanded mandatory integration gates and bilingual DNSSEC, DDR, CMS and acceptance guide.

### 16.1.0

Signed exact DS denial at an explicitly selected delegation.

### 16.2.0

Covering NSEC3 opt-out DS diagnostics without authenticating the delegation.

### 16.3.0

Explicit signed IANA anchor staging without replacing active trust.

### 16.4.0

Experimental DDR DoQ with IP SAN verification before DNS exchange, without fallback.

### 16.5.0

DDR DoQ in TUI and required local QUIC integration test in CI.

### 16.6.0

Validate pinned CA before IANA retrieval; bound download time and handle network errors.

### 16.7.0

Reject parent-directory spelling collisions and additional reserved Windows names.

### 16.8.0

SQLite audit compares actual unique addresses with summary and index.

### 16.9.0

Lock build and browser dependency groups; CI uses locked rather than temporary --with installs.

[Stability 17.0 guide](docs/en/stability17.md)

### 17.0.0

TUI delegation diagnostics, signed anchor staging integration test and bilingual acceptance guide.

### 17.1.0

Reject contradictory exact DS denial evidence.

### 17.2.0

Reject ambiguous exact NODATA across NSEC and NSEC3.

### 17.3.0

Bind DNSSEC responses to the question; no wildcard fallback on contradictory NODATA.

### 17.4.0

Revalidate staged anchor ZIP offline without path extraction.

### 17.5.0

Use signed anchor bundle directly in dnssec-chain after mandatory revalidation.

### 17.6.0

Bound DDR HTTP/2, reject push/trailers, validate Content-Length.

### 17.7.0

Strict DNS leak observation import and bounded source lists.

### 17.8.0

Reject directory payloads and additional private key/SQLite formats in public ZIP.

### 17.9.0

CI checks an existing uv.lock instead of silently rewriting it; resolves only when absent.

[Acceptance and new commands in 18.0](docs/en/stability18.md).

### 18.0.0

Compare signed root anchor packages, integration test and bilingual acceptance guide.

[20.0 stability guide](docs/en/stability20.md)

[20.1–21.0](docs/en/stability21.md)

[21.1–22.0](docs/en/stability22.md)

[22.1–23.0](docs/en/stability23.md)

[Stability 24](docs/en/stability24.md).
