# Extended laboratory 7.0

After overlaying the new files, run `uv lock` and `uv sync --locked`. The existing terminal layout and keyboard/mouse focus remain intact. Open the additional laboratory from the Results and settings section (Ctrl+P finds it). Drag the vertical divider to resize the menu without moving focus; Ctrl+Left/Right remains available. F8 stops batch work between domains or PMTU between probes; in-flight requests may wait for their timeout.

All examples use `uv run python check_dns.py tools ...` from the project directory on Windows, Linux or macOS. Unix also supports `./check-dns.sh tools ...`; on Windows use `.\check-dns.ps1 -Action tools -ToolArgs @('batch','example.com','example.net')`. Laboratory actions do not replace the main report or deliver it to the collector.

## DNS batch

`uv run python check_dns.py tools batch example.com example.net --group Global --transport Auto`

Up to 20 names and 2400 queries, domains sequentially, resolvers concurrently. Uses current A/AAAA settings. No ICMP, SQLite, HTTP or notifications.

## DoQ and DNS over HTTP/3 (experimental)

Install optional dependencies: `uv sync --extra quic`. Example syntax (replace documentation-only addresses and endpoints):

```sh
uv run --extra quic python check_dns.py tools quic example.com --address 192.0.2.53 --endpoint dns.example.com --transport DoQ
uv run --extra quic python check_dns.py tools quic example.com --address 192.0.2.53 --endpoint https://dns.example.com/dns-query --transport H3
```

TLS certificate and name verification are mandatory, no protocol downgrade. QUIC is not included in regular All scans. For TUI use `uv run --extra quic python check_dns.py --tui`. Without aioquic the result is UNSUPPORTED. Live QUIC was not available in the release test environment.

## DNSSEC signatures

Install `uv sync --extra dnssec`. Supply an independently trusted DS for the signing zone (replace the placeholder):

`uv run --extra dnssec python check_dns.py tools dnssec example.com --zone example.com --ds 'TAG ALGORITHM DIGEST_TYPE HEX_DIGEST' --resolver SYSTEM`

Checks SHA-256/384 DS match, DNSKEY RRset signature and exact positive RRset signature. VALID means validation relative to the supplied DS, not a full root-to-leaf chain. Negative proofs, wildcard delegation proofs and CNAME chains are not validated. For both optional feature sets use `uv run --all-extras`.

## PMTU search

`uv run python check_dns.py tools pmtu 192.168.1.1 --max-packet 1500`

IPv4 DF uses system ping, IPv6 support is limited to Linux iputils. Up to 16 probes; only explicit fragmentation reports bound the search. No reply is not a fragmentation report. Interface-bound PMTU is unsupported. ICMP restrictions may prevent measurement.

## Controlled DNS observation

Use a test subzone you control. Generate a unique challenge with `tools leak-token probe.example.com`. The experimental bounded UDP observer accepts only the challenge and minimal zone NS/SOA queries. By default listen on loopback port 5353 for direct local experiments. For delegated testing supply `--listen`, `--port 53`, and `--ns ns.example.com` (existing out-of-zone NS name); configure the parent delegation separately. Maximum 180 seconds or 300 received packets; no recursion, TCP, or DNSSEC. Prefer an existing authoritative server with source logs for real deployments. See the Russian guide for complete command examples. Run `tools leak-probe ZONE --nonce NONCE` on the client; analyze with `tools leak-assess ZONE --nonce NONCE --observations observations.json --allowed EXPECTED_CIDR`. The observation JSON is `{"Observations":[{"Name":"probe-NONCE.ZONE.","ResolverIP":"192.0.2.1","Type":"A"}]}`. The observed recursive source may differ from the configured resolver; matching an allowlist does not prove there are no leaks. No observations means INCONCLUSIVE. The system resolver controls probe timeout. Do not expose a resolver without appropriate permissions.

## Agent matrix and web dashboard

`uv run python check_dns.py tools agent-matrix example.com --profile direct --max-age 3600`

Run `uv run python check_dns.py web` and open `http://127.0.0.1:8765/`. History charts are grouped by agent/profile/domain. The matrix form and `/api/v1/matrix?domain=example.com&profile=direct` compare the latest received reports; 50 agents, 2000 JSON rows, 250 HTML rows maximum. These are not simultaneous measurements. Existing read authentication applies to all new routes. See monitoring instructions for TLS and tokens.

## Anonymous support ZIP

`uv run python check_dns.py tools support-pack reports/REPORT.json support.zip`

Creates a new ZIP containing only status and latency aggregates plus SHA256 manifest. No raw reports, addresses, domains, agent labels, configuration, errors or secrets. Review contents before sharing. The TUI can create a package from its current report after confirmation.

OpenWrt/Keenetic Lite retains its previous functionality; new Python laboratory features require a compatible full environment and were not tested on physical routers.
