# KeeneticOS / Entware (experimental)

The stock KeeneticOS NDM CLI is not an Entware Linux shell. This project targets devices with Entware and BusyBox/ash installed. OPKG support depends on the model and firmware. See the manufacturer's [OPKG guide](https://support.keenetic.com/titan/kn-1812/en/18481-opkg.html) and [Entware USB installation](https://support.keenetic.com/titan/kn-1812/en/20980-installing-the-entware-repository-on-a-usb-drive.html), selecting your exact model. Do not reflash the router for this project.

1. Prepare Entware per the vendor instructions; use its SSH shell with `/opt/bin`, not the NDM CLI. The SSH port is configuration-specific (often 222), verify it first.
2. Copy `check-dns-keenetic.sh`, `check-dns-openwrt.sh`, `config.json` and optional local configuration to `/opt/dns-checker` or a writable directory.
3. Run diagnostics. Explicitly allow jq installation via opkg only if needed.

```sh
cd /opt/dns-checker
sh check-dns-keenetic.sh --help
sh check-dns-keenetic.sh --install-deps --group RU --no-save
sh check-dns-keenetic.sh --group RU --type Both --output-dir /opt/dns-checker/reports
```

The wrapper adjusts PATH only for the current process, checks tools, and installs jq only with the explicit flag if neither JSON tool exists. It does not modify firmware, DNS or firewall. This is experimental Entware/Lite compatibility, not a native KeeneticOS web UI application. No physical Keenetic device was tested. Winetic and other third-party firmware require their own compatibility checks. If Entware is unavailable, use the full tool on a computer behind the router.

## Version 6.0

[Network diagnostics, history and agents](monitoring.md). Lite keeps its existing feature set; SQLite, Textual, DoH/DoT and the full agent require a compatible Python environment. Do not automatically install uv on a router.
