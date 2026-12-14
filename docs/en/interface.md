# Interface and DNS interpretation 6.3

## Version 6.3

- **F12** expands the workspace; press again to restore the menu and statistics. Tab/Shift+Tab restore the normal layout and continue the shared focus cycle. The compact dark theme and Ctrl+Left/Right resizing remain unchanged.
- Separate ICMP, TCP, HTTP, TLS, Network and Retry tabs. Unperformed checks are not treated as failures; the Network tab shows the complete additional measurements as JSON.
- **F11** or right-click (if forwarded by the terminal) opens row actions. Ctrl+R repeats the original transport; Ctrl+T checks every available transport for the selected resolver. The original scan settings, hostname, source interface and DNS port are retained; retry output is separate and does not modify the report or history. Retrying is disabled during a main scan.
- Ctrl+Y copies addresses with the system clipboard (`clip.exe`, `pbcopy`, `wl-copy`, `xclip`, `xsel`); if unavailable, use F11 to view the internal buffer. Ctrl+E exports the selected row to a new CSV under `reports/` with formula-injection protection.
- Save/load up to 50 named diagnostic profiles from the menu. F2 persists them in ignored `config.local.json`. Profiles do not store secrets, collector/Telegram settings or the database path. Loading validates settings but does not start a scan or change network routing.
- SQLite history and report comparison from the menu: select from the latest 100 reports for the current domain, across agents and network profiles. View the full report or comparison without replacing the current scan result.

Run without arguments in a terminal or use `--tui` (`-Tui`). Use `--run` for noninteractive CLI. Experimental Textual: `--tui --textual`. Router Lite remains CLI-only.

| Key | Action |
|---|---|
| Arrows, PgUp/PgDn, Home/End | Move through menu or scroll workspace |
| Tab / Shift+Tab | Switch focus between menu, statistics and workspace |
| Left / Right in menu | Collapse / expand section |
| Ctrl+Left / Ctrl+Right | Change menu width |
| Ctrl+P / Ctrl+D | Search settings / toggle favorite |
| End / Ctrl+L in log | Resume following / toggle follow mode |
| Alt+1…5 | Jump to menu section |
| Enter / Space | Activate / toggle |
| F1 / F2 | Help / save local settings |
| F3 / F4 | Summary / log |
| F5 / F6 | Run / monitor |
| F7 / F8 | Answer groups / stop after active cycle |
| F9 | DNS table |
| Ctrl+F / Ctrl+S | Filter after the run / cycle DNS-table sort order |
| F10 / Esc | Request exit with confirmation; Escape cancels dialogs |

Mouse clicks and wheel events share keyboard focus, including the workspace scrollbar. Clicking a DNS-table header sorts the table; clicking a row selects it. Enter opens query details, Escape returns to the selected row. Manual log navigation pauses follow mode. The log retains the latest 2500 lines. The focused panel has a highlighted border and ● marker. Toggle values and regular values have distinct colors. Exit confirmation defaults to staying in the application and warns about unsaved settings. F2 writes `config.local.json` only. Settings cannot change during a run. Stopping waits for the active cycle, rather than interrupting already sent network requests.

## Interpreting results

IP sets are compared independently for A and AAAA, ignoring order and TTL. NXDOMAIN and NO_RECORDS are definitive negative answers. Timeouts and other errors are counted separately. A group's share is its fraction of definitive answers of that record type, not a vote about correctness. Cross-resolver agreement (same requested transport) and cross-transport agreement are distinct. Differences may arise from caching, CDN policies, geography or DNS filtering; they are not proof of interception.

1. Run Auto for `example.com`; open F7 and inspect groups, TTLs, and members.
2. Select the full preset, enabling all supported transports, authoritative queries and anomaly controls. Compare plain vs encrypted transport of the same resolver.
3. Enable TCP port 443 and pinned HTTPS (optional ASN). Pinned HTTPS sends HEAD `/` to each selected IP on port 443 with the original hostname as Host/SNI, verifies certificates, and does not follow redirects or download page bodies. For nonstandard ports use the normal HTTP/TLS URL option.
4. Repeat on direct and VPN profiles, or use another device or remote agent to compare observations.
5. Set the actual DDNS hostname instead of the documentation domain. An ISP-only DNS timeout does not imply hostname downtime.

Reports expose `AnswerAgreement`, `TransportComparison`, `InterceptionStatus`, and `HistoryStatus`. SKIP means unperformed, PARTIAL_COVERAGE means incomplete coverage, and NO_BASELINE means there is no comparable previous report.


## Laboratory 6.4

See [wizards, catalogue editor, benchmarks, DNS64 and themes](lab.md).
