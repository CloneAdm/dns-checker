# DNS Checker 3.0

Cross-platform DNS/DDNS and ICMP diagnostics. Compare DNS answers from Russian and international resolvers, measure local query duration, and ping unique returned IP addresses once. No changes to network settings.

## Быстрый старт

**Windows:** Windows PowerShell 5.1 or PowerShell 7 on Windows with the built-in `DnsClient` module.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1 -Help
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1 -Domain example.com -Group RU
```

**Linux:** Bash, Python 3.8+, BIND `dig`, iputils `ping`. Debian/Ubuntu:

```bash
sudo apt update && sudo apt install -y python3 dnsutils iputils-ping
bash check-dns.sh --help
bash check-dns.sh --domain example.com --group RU
```

Fedora/RHEL: `sudo dnf install python3 bind-utils iputils`. Arch: `sudo pacman -S python bind iputils`. Ordinary desktop Linux is the intended platform; BusyBox/OpenWrt ping flags may differ.

## Configuration / Настройки

Both implementations read the same `config.json`. To keep personal domains, servers and report paths out of Git, copy it to `config.local.json` (gitignored). If this local file exists, it replaces the entire standard configuration. `-Config` / `--config` selects an explicit alternative. CLI flags override corresponding settings. The local file must contain the full config, not just changed keys.

```powershell
Copy-Item .\config.json .\config.local.json
notepad .\config.local.json
```

```bash
cp config.json config.local.json
nano config.local.json
```

| JSON key | Default | Meaning |
|---|---|---|
| Domain | example.com | ASCII hostname (IDN in punycode) |
| Group | All | All, RU, ISP, Global, System, Custom |
| Type | A | A / AAAA / Both |
| Count | 3 | ICMP packets per unique IP (1–20) |
| TimeoutMs | 1500 | Per-packet ping timeout (100–15000 ms) |
| DnsTimeoutSeconds | 3 | Linux dig timeout in seconds (1–30) |
| DnsTries | 1 | Linux dig attempts (1–5) |
| TcpOnly | false | TCP DNS, otherwise native default with fallback |
| NoPing | false | Skip ICMP |
| NoSave | false | Skip report files |
| OutputDir | reports | Relative to project root, or absolute |
| Server | [] | Additional resolver addresses (array of strings) |
| Resolvers | 40 entries | Catalogue of Name, DNS, Group objects; SYSTEM means configured resolver |

Windows uses `Resolve-DnsName -QuickTimeout`; native DNS client controls timeout/retries, so `DnsTimeoutSeconds` and `DnsTries` apply only to Linux. DNS_ms is local wall-clock query duration, not a wire RTT. On Linux `dig -r` ignores ~/.digrc. System mode uses configured DNS only, not hosts-file or mDNS. TCP default fallback is possible.

## Commands / Команды

| Purpose | Windows (PowerShell) | Linux |
|---|---|---|
| Help | ` .\check-dns.ps1 -Help` | `./check-dns.sh --help` |
| List | ` .\check-dns.ps1 -List` | `./check-dns.sh --list` |
| Russian | ` .\check-dns.ps1 -Group RU` | `./check-dns.sh --group RU` |
| ISP | ` .\check-dns.ps1 -Group ISP` | `./check-dns.sh --group ISP` |
| System | ` .\check-dns.ps1 -Group System` | `./check-dns.sh --group System` |
| IPv4 + IPv6 | ` .\check-dns.ps1 -Type Both` | `./check-dns.sh --type Both` |
| Custom | ` .\check-dns.ps1 -Group Custom -Server '192.168.1.1,8.8.8.8'` | `./check-dns.sh --group Custom --server 192.168.1.1,8.8.8.8` |
| TCP only | ` .\check-dns.ps1 -TcpOnly` | `./check-dns.sh --tcp-only` |
| DNS only | ` .\check-dns.ps1 -NoPing -NoSave` | `./check-dns.sh --no-ping --no-save` |
| Ping count | ` .\check-dns.ps1 -Count 5 -TimeoutMs 3000` | `./check-dns.sh --count 5 --timeout-ms 3000` |

Windows commands assume execution is allowed for the current process (`Set-ExecutionPolicy -Scope Process Bypass`); Linux commands can also use `bash check-dns.sh`.

## Results

Live progress, colored statuses, DNS answers with TTL/CNAME, unique IP comparison, ping loss and average RTT, top 10 successful queries. TXT, CSV and JSON reports share the same logical schema. Reports are ignored under the default folder; do not commit reports stored elsewhere. Linux supports `NO_COLOR=1`.

DNS replies are not proof that a resolver was reached directly: intermediaries can intercept plain DNS. ISP resolvers may be restricted to subscribers. The server catalogue is inherited from version 2.0, not a guarantee of availability; filtered services can legitimately return different answers. No live verification of each resolver is included. ICMP failure does not prove a service is down; no port checks are performed. DNS queries are sequential; offline resolvers can make a run slow. Reports can contain private hostnames and IPs.

## Tests

```bash
python3 -m unittest discover -s tests -v
bash -n check-dns.sh
```

Tests use mocked DNS and ping replies (no Internet required). GitHub Actions also runs Windows parser/help/list checks. Live network tests are intentionally manual. A finished scan returns exit status 0 even if individual queries failed; inspect the report for outcomes.
