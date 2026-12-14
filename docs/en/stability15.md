# Stabilization 14.1–15.0

- 14.1: corrupt previous JSON no longer prevents new SQLite measurements.
- 14.2: strict Unicode and bounded JSON imports.
- 14.3/14.4: conservative positive wildcard DNSSEC with explicit closest encloser and NSEC/NSEC3 without opt-out. Signatures and next-closer denial required.
- 14.5: local root-anchor XML pinned by an independently trusted SHA256. A hash of the same unverified download does not establish trust. CMS/RFC5011 automation is not implemented.
- 14.6: `tools ddr-verify --resolver 1.1.1.1 --target <TLS-name> --alpn dot --query example.com` tests a DNS transaction in the same authenticated TLS connection. DNS_VERIFIED means a matching transaction, not a positive RCODE. OS DNS is unchanged.
- 14.7: conservative wildcard NODATA without opt-out.
- 14.8: CI required tests cannot silently skip.
- 14.9: malformed timestamps counted separately in monitoring coverage.
- 15.0: inspect a public ZIP without extracting: `uv run python release_verify.py archive.zip --sha256 <trusted SHA256>`.

Example: `uv run --extra dnssec python check_dns.py tools dnssec-chain example.com --root-xml data/root-anchors.xml --root-sha256 <trusted SHA256>`. Trust the XML independently; format: https://www.rfc-editor.org/rfc/rfc9718.html .

Open: NSEC3 opt-out, full negative CNAME/DNAME, automated authenticated trust-anchor updates, real QUIC/Textual/browser HTTP, external services and physical hardware, uv.lock and portable binaries. Preparing CI does not prove CI passed.
