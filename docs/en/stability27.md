# DNS Checker 26.1–27.0


## 26.1.0

Scheduled delivery preserves new measurements when notification history is corrupt.

## 26.2.0

DNS rules validate actual IP families and unique address counts.

## 26.3.0

Saved reports use strict validation; corrupt history returns HTTP 409 on detail pages.

## 26.4.0

Route parsing rejects spaced upper bounds and signed RTT values.

## 26.5.0

Collector acknowledgements require bounded strict JSON and HTTP 200; no ambiguous UUIDs.

## 26.6.0

Heartbeat requires HTTP 200 and enforces a response reading budget.

## 26.7.0

Network snapshots reject empty, control-character and oversized interface names.

## 26.8.0

Root anchor XML rejects ambiguous mixed text inside TrustAnchor.

## 26.9.0

JUnit verification reads a bounded UTF-8 snapshot without DTD declarations.

## 27.0.0

Release collection optionally verifies an independently trusted manifest SHA256 before opening archives.
