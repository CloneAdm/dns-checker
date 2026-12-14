# Stabilization 25.0

## 24.1.0

Agent inventory flags truncated source samples.

## 24.2.0

Manual retry excludes active leases before applying its selection limit.

## 24.3.0

Delivery revalidates stored JSON before making a network request.

## 24.4.0

Metrics use one snapshot and emit NaN for corrupt timestamps.

## 24.5.0

MTR rejects duplicate JSON keys and trailing garbage.

## 24.6.0

Router Lite import rejects control characters and duplicate normalized IPs within a row.

## 24.7.0

ICMP/TCP rules reject extra, duplicate or missing-address measurements as proof of complete success.

## 24.8.0

JUnit rejects misplaced nested error, failure and skip markers.

## 24.9.0

ZIP validation rejects oversized path components for common Windows and Linux filesystems.

## Limitations

Open: complete recursive DNSSEC insecure/bogus classification, automated trust anchor rollover, live IANA verification, QUIC, Textual, browser HTTP/SSE, physical routers, native Windows/macOS, Telegram/Grafana, binaries and uv.lock. Tests do not substitute for acceptance. Automatic trust replacement remains disabled.

## 25.0.0

Incidents cross-check DNS rows against summary counters; Compose image label updated.

