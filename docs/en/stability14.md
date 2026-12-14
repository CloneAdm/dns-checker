# Stability 13.1–14.0

Hardening of DNS response parsing, incomplete scheduled probe coverage, snapshot import, heartbeat timestamps, SQLite audit, availability calculations, web schedule editor, DNSSEC NODATA, QUIC endpoint validation and support ZIP publication.

Support ZIP publication requires hard links and never overwrites a destination. An empty schedule array removes the schedule only with a matching revision and no active schedule. UNKNOWN is not success.

External Windows/macOS, physical router, Telegram/Grafana, delegated DNS zone, real QUIC/HTTP3 and browser testing, full wildcard/negative DNAME/opt-out validation, PyInstaller builds and a reproducible uv.lock remain open.

Positive DNAME validation verifies the signature, computes the target, and checks synthesized CNAME. See RFC 6672: https://www.rfc-editor.org/rfc/rfc6672.html
