# DNS Checker 19.1–20.0

- **19.1.0** — Reject wildcard fallback after structurally ambiguous NODATA.

- **19.2.0** — Reject multi-record denial RRsets in DS and opt-out diagnostics.

- **19.3.0** — Reject wildcard when a competing NSEC3 group proves exact next closer.

- **19.4.0** — Require an unambiguous plain-text root Zone element.

- **19.5.0** — Pin both trust-anchor packages during comparison.

- **19.6.0** — Check IANA fetch deadline before and after network reads.

- **19.7.0** — Validate percent encoding in DDR DoH POST paths.

- **19.8.0** — Bound JSON integer length consistently across supported Python versions.

- **19.9.0** — Require portable ZIP compression and compare size from verified snapshot.

`tools anchors-compare CURRENT CANDIDATE --root-ca CA --root-ca-sha256 HASH --current-sha256 OLD_HASH --candidate-sha256 NEW_HASH`: optionally pin both packages. RFC 5011 rotation and full insecure/bogus classification are not implemented. External QUIC, Windows/macOS, physical routers, IANA, Telegram/Grafana and portable builds need acceptance testing. No fabricated lockfile is supplied. The IANA budget does not interrupt an active request before its timeout.

- **20.0.0** — Treat corrupt indexed availability counters as unknown.
