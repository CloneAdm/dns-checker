# OpenWrt / BusyBox Lite

Copy `check-dns-openwrt.sh`, `config.json` and optionally `config.local.json` into `/tmp/dns-checker-project` using SCP/SFTP (older SCP may require `scp -O`). Open SSH. Verify BusyBox, nslookup, ping, timeout, awk and jsonfilter or jq. If needed install jq with the package manager for your firmware (opkg/apk); do not mix architectures.

```sh
cd /tmp/dns-checker-project
sh check-dns-openwrt.sh --help
sh check-dns-openwrt.sh --group RU --type Both
sh check-dns-openwrt.sh --watch --watch-interval 60
```

Lite supports sequential conventional DNS, A/AAAA if supported by nslookup, ICMP, TSV and watch. No uv, Python, guaranteed TCP transport, DoH/DoT, authoritative checks, HTML or full-screen TUI. Default output `/tmp/dns-checker` is volatile. No firewall, route or DNS settings are changed.

## Version 6.0

[Network diagnostics, history and agents](monitoring.md). Lite keeps its existing feature set; SQLite, Textual, DoH/DoT and the full agent require a compatible Python environment. Do not automatically install uv on a router.
