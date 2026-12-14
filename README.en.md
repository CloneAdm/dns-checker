# DNS Checker 5.0

[Russian README (primary)](README.md) · [Changelog (Russian)](CHANGELOG.md)

A cross-platform DNS, DDNS and network diagnostics utility with a Russian-first full-screen terminal dashboard. Arrow keys, Tab, mouse and dialogs are supported. The Lite variant targets routers with BusyBox.

## Quick start

Windows: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1`.
Linux/macOS: `bash ./check-dns.sh`.

The launchers locate uv or download Astral's official HTTPS installer to install uv under `.tools/uv`, without elevation or changing the shell profile. `uv run` creates the project environment, obtains Python if necessary, and synchronizes dependencies. Internet access and a writable project directory are required on first launch; Unix requires curl. Existing `uv.lock` is respected with `--locked`. Set `DNS_CHECKER_OFFLINE=1` to prohibit bootstrap downloads, or `DNS_CHECKER_PYTHON` to an existing Python interpreter with dependencies installed.

## Controls

Up/Down and Enter navigate and activate menu items. Tab/Shift+Tab switch focus to/from the scrollable log. Mouse clicks and scrolling are supported. F5 starts diagnostics; F2 saves local settings. Escape/Ctrl+C requests a stop after the current scan or exits when idle. The dashboard shows live DNS progress, counts, status bars, latency bars, unique IPs and evidence-based findings. Use a UTF-8 terminal of approximately 100×28 or larger. The UI remains Russian; these instructions are available in English.

## CLI

```bash
./check-dns.sh --help
./check-dns.sh --list --group RU
./check-dns.sh --domain example.com --full --type Both --ports 443,80
./check-dns.sh --watch --watch-interval 60 --watch-rounds 0
```

Windows: ` .\check-dns.ps1 -Domain example.com -Full -Type Both -Ports '443,80'`.
Without arguments, an interactive terminal opens the dashboard; a noninteractive terminal runs a scan. `--run` skips the UI; `--tui` requires a TTY.

`config.json` contains the resolver catalog and defaults. Ignored `config.local.json` overrides individual keys; CLI wins. Copy `config.local.example.json` to `config.local.json` and set your domain. The JSON schema and status codes remain compatible. See the [Russian configuration reference](README.md#cli-и-конфигурация) and platform guides. Reports include TXT/CSV/JSON/offline HTML; history compares corresponding DNS queries. DoH/DoT require catalog endpoints and validate TLS. The .invalid canary and transport discrepancies are signals, not proof of interception. Authoritative checks use a configurable recursive bootstrap, not a full root trace. AD does not mean local DNSSEC validation. ICMP failure is not proof of service failure. TCP connections are opt-in. Codes: 0 positive DNS response, 1 none, 2 error, 3 expected mismatch if enabled, 4 change if enabled, 130 interrupted CLI.

| Platform | English | Russian |
|---|---|---|
| Windows | [Guide](docs/en/windows.md) | [RU](docs/ru/windows.md) |
| Linux | [Guide](docs/en/linux.md) | [RU](docs/ru/linux.md) |
| macOS | [Guide](docs/en/macos.md) | [RU](docs/ru/macos.md) |
| Docker | [Guide](docs/en/docker.md) | [RU](docs/ru/docker.md) |
| OpenWrt / BusyBox | [Guide](docs/en/openwrt.md) | [RU](docs/ru/openwrt.md) |
| KeeneticOS / Entware | [Guide](docs/en/keenetic.md) | [RU](docs/ru/keenetic.md) |

Development: `uv lock`, `uv sync --locked`, `uv run --locked pytest -v`. Private configuration, local tooling, reports and virtual environments are ignored. The previous Git commits are preserved. Inspired by [Trippy](https://trippy.rs/), [btop](https://github.com/aristocratos/btop), and [Doggo](https://doggo.mrkaran.dev/docs/), with independently implemented code. No license selected yet.
