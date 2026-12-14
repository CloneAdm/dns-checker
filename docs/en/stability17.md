# DNS Checker 17.0 — delegation, DDR DoQ and acceptance

Releases 16.1–17.0 are cumulative. Stop monitoring, back up SQLite, verify the public ZIP with a trusted copy of release_verify.py before overlaying it. It contains no .git or local data.

## Negative DS

`uv run --extra dnssec python check_dns.py tools dnssec-chain child.example --type DS --negative --parent example --root-ds $RootDS`

The parent is explicit. INSECURE_DELEGATION means exact signed DS denial with NS and no SOA. OPTOUT_POSSIBLE means a verified closest provable encloser and signed covering opt-out; neither delegation existence nor child data is authenticated. These statuses are not VALID and return exit code 1. Full recursive insecure/bogus classification, all opt-out cases and RFC 5011 are not implemented. See RFC 5155 sections 8.9 and 9.2. Also available from the TUI lab.

## Signed IANA candidate

`uv run python check_dns.py tools anchors-stage data/root-candidate.zip --root-ca data/iana-ca.pem --root-ca-sha256 $TrustedCAHash`

Use an independently trusted CA and pin. Only the two fixed HTTPS IANA files are fetched. Size limits, CA pin and CMS are checked. A new ZIP containing XML and signature is published without overwriting; active anchors remain unchanged. Reverify with dnssec-chain --root-xml/--root-cms before adopting. This is not automatic trust rotation or protection against replay of still-valid signed XML. Requires OpenSSL 3 and IANA connectivity. Local CMS is tested with mocked HTTP, not real IANA. See RFC 9718.

## DDR DoQ

`uv run --extra quic python check_dns.py tools ddr-verify --resolver $ResolverIP --target $TLSName --port 853 --alpn doq --query example.com`

Experimental: verify TLS chain, hostname, exact DNS SAN and original IP SAN before sending an A query in the same QUIC connection. No fallback or interface binding. Uses an internal aioquic 1.x peer-certificate attribute, failing closed on API changes. The required CI integration test is test_ddr_doq_live. Do not claim working DoQ until the real test passes. DoT and HTTP/2 remain available.

## Acceptance

Run `uv lock`, `uv sync --locked --all-extras`, and `uv run --locked --all-extras pytest -q`. Build and browser dependency groups resolve through the lock; CI no longer uses temporary --with installations for these packages. Without a retained lock, repeat resolution is not reproducible. Run Linux/Windows/macOS and browser CI, check required JUnit tests, then run portable workflow and smoke-test artifacts on target OSes. Validate Router Lite on physical routers, Telegram/Grafana, external DNS leak with a delegated test zone, and genuine IANA CMS. These external acceptance tasks are not confirmed by local builds. SQLite audit checks actual unique addresses; ZIP verification rejects parent directory spelling collisions.
