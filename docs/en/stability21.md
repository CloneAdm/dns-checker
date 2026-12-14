# DNS Checker 20.1–21.0

## 20.1.0

Bind single-zone DNSSEC verification to its question and reject CNAME conflicts.

## 20.2.0

Reject empty signed DNSSEC RRsets.

## 20.3.0

Reject ambiguous attributes on IANA XML scalar fields.

## 20.4.0

Restrict trust-anchor archive compression formats.

## 20.5.0

Require an exact DDR DNS question match.

## 20.6.0

Reject ambiguous version declarations in release archives.

## 20.7.0

Require full positive DNS IP coverage for ICMP and TCP rules.

## 20.8.0

Audit SQLite timestamps and require timezone information.

## 20.9.0

Validate network snapshot schema and interface IP addresses.

## Verification limits

Full DNSSEC validation, RFC 5011, QUIC, physical routers, native Windows/macOS, external services and standalone binaries are not verified. Trust is never changed automatically. Public ZIPs contain sources, not executables.

## 21.0.0

Compare heartbeat freshness before rounding and handle corrupt collection ZIPs.
