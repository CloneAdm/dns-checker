# Linux

Install missing system utilities on Debian/Ubuntu:

```bash
sudo apt install curl iputils-ping ca-certificates
```

Fedora: `sudo dnf install curl iputils ca-certificates`; Arch: `sudo pacman -S curl iputils ca-certificates`. The launcher itself does not use sudo.

```bash
cd dns-checker
bash ./check-dns.sh
```

uv, Python, .venv and dependencies are prepared automatically. Use a TTY over SSH (`ssh -t`). For automation pass `--run` or CLI options, or `--watch --watch-interval 60`. `DNS_CHECKER_OFFLINE=1 ./check-dns.sh` prevents network bootstrap (requires cached dependencies). Reports are in reports/. If ping lacks privileges, configure the system utility appropriately or use `--no-ping`.

## Version 6.0

[Network diagnostics, history and agents](monitoring.md). Install native route tools when needed (tracert on Windows, traceroute/MTR on Unix). prompt_toolkit is the default UI; experimental Textual is selected by `--tui --textual`. Additional checks are opt-in.
