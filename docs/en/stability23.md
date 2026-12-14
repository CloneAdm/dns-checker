# DNS Checker 22.1–23.0

## 22.1.0

Fix cancellation race in parallel scheduling.

## 22.2.0

Do not classify schedule output failures as measurement failures.

## 22.3.0

Bound Router Lite reads and reject duplicate ICMP observations.

## 22.4.0

Reject overflowing traceroute latency values.

## 22.5.0

Validate DNS addresses when loading network snapshots.

## 22.6.0

Require canonical versions in standalone release verification.

## 22.7.0

Check JUnit test and skip counts against actual cases.

## 22.8.0

Prioritize configured agents in bounded heartbeat inventory.

## 22.9.0

Validate backup retention even when the maintenance loop is stopped.

## Limits

Full DNSSEC classification and RFC 5011 are not implemented. QUIC, native platforms, external services and standalone builds require acceptance; locking requires package access.

## 23.0.0

Keep malformed optional measurements UNKNOWN rather than false PASS.
