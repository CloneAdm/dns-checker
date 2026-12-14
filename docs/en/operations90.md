# Monitoring operations 9.0

[Russian](../ru/operations90.md) · [Home](../../README.en.md)

## Interface and cancellation

The existing prompt_toolkit layout, shared mouse/keyboard focus, Tab/Shift+Tab, themes and exit confirmation are retained. Use Ctrl+P to find background task status, last laboratory result, schedule, DNS events, local network inventory or catalog audit. Status and previous results can be viewed during execution; only one measurement task runs at a time in the TUI. F8 stops submitting new DNS requests and subsequent stages. In-flight requests, Windows Ping, traceroutes and certain operations may still wait for their timeout or sub-operation to finish. An incomplete cycle is not persisted before the commit point; an already completed report is not rolled back once persistence starts. Partial on-screen data may remain preliminary.

## Schedule

Open the schedule editor from the TUI. Add or edit a named task with a domain, interval of 30–86400 seconds, group, type and transport. It saves to `data/schedule.json`, not the public configuration. Removing a task leaves historical reports intact. Use 0 cycles for continuous monitoring or 1 for one attempt per task. Alternatively copy and edit `schedule.example.json`:

```bash
uv run python check_dns.py tools schedule data/schedule.json --cycles 1
uv run python check_dns.py tools schedule data/schedule.json --cycles 0
```

The scheduler persists DNS only in SQLite; it does not automatically perform HTTP, ICMP, Telegram, Webhook or collector delivery. Tasks are sequential with parallel DNS requests within each task. Intervals begin after completion. An OS file lock prevents duplicate execution of the same schedule path. Changes to the JSON are read on restart, not hot reloaded. Ctrl+C stops CLI; SIGTERM requests cooperative cancellation. F8 stops TUI. Cycle counters count started attempts.

## DNS events and web dashboard

New reports generate `DNS_NO_POSITIVE`, `DNS_POSITIVE_RETURNED` and `DNS_IP_CHANGED` observations in the same SQLite transaction. Duplicate UUIDs do not duplicate events. Comparisons require matching agent/profile/domain, query key sets and interface. Events follow receipt order rather than measurement order, so delayed delivery may reorder them. Old reports are not backfilled; pruning removes related events. NXDOMAIN and empty answers can be legitimate. Events are observations rather than proven outages or notification-delivery receipts.

Start `./check-dns.sh web` (or `./check-dns.ps1 -Action web` in PowerShell), visit `http://127.0.0.1:8765/` and choose automatic refresh of 5, 15, 30 or 60 seconds, or off. Filters remain in the URL. `/incidents` and `/api/v1/incidents` share the existing authorization. Agent request bodies have a 20-second read deadline. External binds still require TLS and tokens as in 8.0.

## Explicit startup registration

Run `uv sync`, prepare `data/schedule.json` and verify one cycle first. Startup templates use the existing virtual environment and do not download packages in the background.

**Linux/systemd:** the user-unit template expects `~/dns-checker`; edit WorkingDirectory and ExecStart in your copy if needed.

```bash
mkdir -p ~/.config/systemd/user
cp services/dns-checker.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now dns-checker.service
systemctl --user status dns-checker.service
journalctl --user -u dns-checker.service -f
# Disable and stop:
systemctl --user disable --now dns-checker.service
```

Running after logout depends on linger and OS policy. The template does not enable linger. [systemd documentation](https://freedesktop.org/software/systemd/man/latest/systemd.service.html).

**Windows:** from PowerShell in the project, `& .\services\register-monitor.ps1` registers a current-user logon task (not a native Windows service). Start immediately with `Start-ScheduledTask -TaskName 'DNS Checker Monitor'`. Remove with `& .\services\register-monitor.ps1 -Remove`. The script refuses to overwrite an existing task. [Task Scheduler documentation](https://learn.microsoft.com/windows/win32/taskschd/schtasks).

## Local inventory and catalog audit

```bash
uv run python check_dns.py tools local-network
uv run python check_dns.py tools catalog-audit
uv run python check_dns.py tools catalog-audit --probe
```

Inventory reads interfaces, configured system DNS and default routes: Linux `ip -j route`, Windows `Get-NetRoute`, macOS `route -n get`. Missing tools yield PARTIAL. It does not identify router WAN IP, actual internet egress or DNS leakage. Audit is offline by default; it validates the resolver catalog and lists transport support. Explicit `--probe` sends one Auto/A request for example.com to every enabled resolver (including ISP); it does not test DoH/DoT or official address currency. No automatic catalog or OS configuration updates.

These additions require the full Python version; Router Lite is unchanged. Native Windows/systemd registration, macOS and physical routers remain untested on target devices. Textual remains experimental. No new dependencies.
