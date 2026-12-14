# DNS Checker 6.1

[Russian README (primary)](README.md) · [Changelog (Russian)](CHANGELOG.md)

A cross-platform DNS, DDNS and network diagnostics utility with a Russian-first full-screen terminal dashboard. Arrow keys, Tab, mouse and dialogs are supported. The Lite variant targets routers with BusyBox.

## Quick start

Windows: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1`.
Linux/macOS: `bash ./check-dns.sh`.

The launchers locate uv or download Astral's official HTTPS installer to install uv under `.tools/uv`, without elevation or changing the shell profile. `uv run` creates the project environment, obtains Python if necessary, and synchronizes dependencies. Internet access and a writable project directory are required on first launch; Unix requires curl. Existing `uv.lock` is respected with `--locked`. Set `DNS_CHECKER_OFFLINE=1` to prohibit bootstrap downloads, or `DNS_CHECKER_PYTHON` to an existing Python interpreter with dependencies installed.

## Controls

The default full-screen prompt_toolkit UI includes colored values, highlighted focus, grouped settings, logs, summaries, response groups, a filterable DNS table, and contextual help. Tab/Shift+Tab, arrows, mouse, and exit confirmation are supported. A UTF-8 terminal of at least 120×32 is recommended. Experimental Textual: `--tui --textual` (Windows: `-Tui -Textual`). `--legacy-tui` explicitly chooses the main UI. Without a TTY, the CLI runs. SQLite history and profile comparison remain available via CLI and web dashboard.

[Keyboard and DNS discrepancy guide](docs/en/interface.md).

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
