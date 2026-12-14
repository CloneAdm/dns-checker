# Changelog

## 4.0.0

- Authoritative NS discovery and direct nonrecursive checks; bounded discovery, AA verification and inconclusive/CNAME handling.
- Interception indicators using reserved .invalid canaries and matched plain/secure transport comparisons.
- Foreground DDNS watch with history and status/IP change events; optional exit on change.
- Standalone HTML charts, diagnostic assessment and next steps.
- Rich default interactive TUI, quick/full/DDNS presets, custom DNS, timeouts, expected IPs, local settings persistence.
- uv project metadata and dev group, uv-first Windows/Linux wrappers and Docker/CI configuration. Lock generation requires network access.
- OpenWrt/BusyBox Lite with shared JSON, A/AAAA, ICMP, TSV and watch.
- Expanded local integration and UI tests.

## 3.1.0

- Shared Python engine for Windows and Linux; native PowerShell 3.0 remains available.
- Parallel DNS, ICMP and opt-in TCP checks; strict UDP, TCP, automatic fallback, DoH and DoT.
- TLS verification, configurable bootstrap IPs, same-resolver transport comparison, DNSSEC AD flag reporting.
- History comparison, expected IP validation, HTML reports, CSV formula protection and explicit exit codes.
- Layered JSON configuration, Dockerfile, expanded Windows/Linux CI and local UDP integration test.
- Private config and reports excluded from Git and Docker build context.

## 3.0.0

Initial cross-platform DNS checker with 40 resolver entries and shared JSON configuration.
