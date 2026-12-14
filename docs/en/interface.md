# Interface and DNS interpretation 6.1

Run without arguments in a terminal or use `--tui` (`-Tui`). Use `--run` for noninteractive CLI. Experimental Textual: `--tui --textual`. Router Lite remains CLI-only.

| Key | Action |
|---|---|
| Arrows, PgUp/PgDn, Home/End | Move through menu or scroll workspace |
| Tab / Shift+Tab | Switch focus between menu, statistics and workspace |
| Alt+1…5 | Jump to menu section |
| Enter / Space | Activate / toggle |
| F1 / F2 | Help / save local settings |
| F3 / F4 | Summary / log |
| F5 / F6 | Run / monitor |
| F7 / F8 | Answer groups / stop after active cycle |
| F9 | DNS table |
| Ctrl+F / Ctrl+S | Filter after the run / cycle DNS-table sort order |
| F10 / Esc | Request exit with confirmation; Escape cancels dialogs |

Mouse clicks select menu items or tabs; scrolling is supported. The focused panel has a highlighted border and ● marker. Toggle values and regular values have distinct colors. Exit confirmation defaults to staying in the application and warns about unsaved settings. F2 writes `config.local.json` only. Settings cannot change during a run. Stopping waits for the active cycle, rather than interrupting already sent network requests.

## Interpreting results

IP sets are compared independently for A and AAAA, ignoring order and TTL. NXDOMAIN and NO_RECORDS are definitive negative answers. Timeouts and other errors are counted separately. A group's share is its fraction of definitive answers of that record type, not a vote about correctness. Cross-resolver agreement (same requested transport) and cross-transport agreement are distinct. Differences may arise from caching, CDN policies, geography or DNS filtering; they are not proof of interception.

1. Run Auto for `example.com`; open F7 and inspect groups, TTLs, and members.
2. Select the full preset, enabling all supported transports, authoritative queries and anomaly controls. Compare plain vs encrypted transport of the same resolver.
3. Enable TCP port 443 and pinned HTTPS (optional ASN). Pinned HTTPS sends HEAD `/` to each selected IP on port 443 with the original hostname as Host/SNI, verifies certificates, and does not follow redirects or download page bodies. For nonstandard ports use the normal HTTP/TLS URL option.
4. Repeat on direct and VPN profiles, or use another device or remote agent to compare observations.
5. Set the actual DDNS hostname instead of the documentation domain. An ISP-only DNS timeout does not imply hostname downtime.

Reports expose `AnswerAgreement`, `TransportComparison`, `InterceptionStatus`, and `HistoryStatus`. SKIP means unperformed, PARTIAL_COVERAGE means incomplete coverage, and NO_BASELINE means there is no comparable previous report.
