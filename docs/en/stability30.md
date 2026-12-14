# Stabilization 29.1–30.0

## 29.1.0

SQLite audit detects canonical DNS duplicates and address family mismatches.

## 29.2.0

DNSSEC inherits the task cancellation event and checks it after receiving a response.

## 29.3.0

Heartbeat loop respects inherited cancellation.

## 29.4.0

Backup loop does not start another operation after inherited cancellation.

## 29.5.0

Release verification checks local ZIP headers against the central directory and rejects alternate paths.

## 29.6.0

Signed anchor bundles also reject ambiguous local ZIP headers.

## 29.7.0

Schedule web editor accepts UTF-8 JSON without implicit UTF-16/32 detection.

## 29.8.0

Collector and heartbeat reject duplicate authorization; report ingestion requires UTF-8.

## 29.9.0

Webhook queue refuses to sign corrupted JSON or a notification with a mismatched UUID.

## 30.0.0

Comparison of currently valid DS in two signed bundles uses the same UTC instant.
