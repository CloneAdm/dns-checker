# DNS Checker 18.1–19.0

- **18.1.0** — Strict DDR DNS response question matching.
- **18.2.0** — Consistent IANA bundle hash and bounded HTTP length.
- **18.3.0** — Pin operator-approved trust anchor bundle.
- **18.4.0** — Strict root DS fields and validity windows.
- **18.5.0** — Reject opt-out fallback across contradictory NSEC3 parameter groups.
- **18.6.0** — Durable schedule save and cleanup after write failure.
- **18.7.0** — Bounded web schedule reads without stat/read race.
- **18.8.0** — Reject duplicate UUID acknowledgment for corrupt historical JSON.
- **18.9.0** — Reject local cache, build output and database files in public ZIPs.

Use `--bundle-sha256` with `anchors-review` or `dnssec-chain --root-bundle` to pin an operator-approved ZIP. `SHA256` denotes the ZIP and `XMLSHA256` denotes the XML. This is not automated RFC 5011 rollover.

Verify a collection with `python release_collection.py manifest.json`; obtain the manifest independently. Portable CI requires an existing uv.lock by default, with explicit opt-out for exploratory builds. Complete insecure/bogus classification, automatic anchor rollover, real QUIC/GUI/router testing, external services and native builds remain outstanding.
- **19.0.0** — Collection verification and strict lock gate for portable builds.
