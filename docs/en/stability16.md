# DNS Checker 16.0 — DNSSEC/DDR and stability

Releases 15.1–16.0 are cumulative. Stop monitoring and back up SQLite before overlaying the public ZIP; it excludes Git metadata and local state. Verify the ZIP using a trusted copy of `release_verify.py`.

## DNSSEC

`tools dnssec-chain --negative` verifies signed CNAME/DNAME redirections, then independently queries the canonical name for a supported terminal denial. `CanonicalName` and `CNAME` identify the validated chain. NXDOMAIN describes the terminal name, not the existing alias. Ambiguous or unsigned redirects and loops are rejected. Exact NSEC3 NODATA accepts the opt-out bit on the matched hash (RFC 5155 section 8.5); covering opt-out proofs and insecure delegations remain unsupported.

Root trust may be supplied as DS values, a locally pinned XML digest, or XML with detached DER CMS and an independently pinned CA file (OpenSSL 3.x). Use a CA specifically trusted for the IANA signature, not a generic TLS CA bundle. System CA stores are disabled. Example:

```powershell
uv run --extra dnssec python check_dns.py tools dnssec-chain example.com --root-xml data/root-anchors.xml --root-cms data/root-anchors.p7s --root-ca data/iana-ca.pem --root-ca-sha256 $TrustedCAHash --negative
```

CMS was tested with a locally generated certificate, not the live IANA signature. No automatic fetching or trust replacement occurs. Official source: https://www.iana.org/dnssec/files.

## DDR HTTP/2

```powershell
uv run python check_dns.py tools ddr-verify --resolver $ResolverIP --target $TLSName --port 443 --alpn h2 --query example.com --path /dns-query
```

Use the actual advertised POST path, without URI templates. The DNS transaction uses the same authenticated TLS connection, with hostname, certificate chain, original IP SAN and ALPN checks. HTTP status 200 and application/dns-message are required, with bounded response and deadline. DNS_VERIFIED proves DNS exchange, not a positive answer. No OS resolver changes or DDR DoQ are performed. Both root trust selection and DDR transactions are available in the TUI.

## Data and releases

SQLite inspection runs in a read-only transaction with trusted schemas disabled. ZIP verification rejects path collisions, special members, encrypted members and invalid Windows filenames; digest and contents are inspected from one snapshot. This is not a digital signature or a source audit.

## Acceptance

Run `uv sync --all-extras`, `uv run --all-extras pytest -q`, and `uv run python check_dns.py tools doctor`. CI requires the new DDR HTTP/2, CMS, exact opt-out, negative alias and NSEC3 wildcard tests. Real QUIC, Textual, browser SSE, portable builds, Windows/macOS, router hardware, external Telegram/Grafana and a delegated DNS leak zone still need appropriate environments. Generate `uv.lock` when package sources are available. Do not claim full production readiness without these checks.
