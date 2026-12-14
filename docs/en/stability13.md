# Stabilization 12.1–13.0

Ten cumulative releases retain the existing SQLite format and local configuration, with stricter input validation.

| Release | Change |
|---|---|
| 12.1 | Strict bounded JSON for configuration, rules and schedules |
| 12.2 | Auxiliary report validation at collector ingestion |
| 12.3 | Order-independent UUID idempotency; reject duplicate DNS query identities |
| 12.4 | Stale delivery completion cannot overwrite a newer attempt (SUPERSEDED) |
| 12.5 | Three-valued rule evaluation preserves UNKNOWN for missing measurements |
| 12.6 | Consistent SQLite availability snapshot, UTC normalization and rule validation with empty history |
| 12.7 | Corrupt backups do not count towards the healthy backup retention quota |
| 12.8 | Bounded DDR candidate set and rejection of unsupported offers |
| 12.9 | Reject ambiguous DNSSEC RRsets and bound denial proofs |
| 13.0 | Reject ambiguous historical comparisons without losing new reports |

Stop monitoring, back up private data, then overlay the public archive onto the project. Preserve `.git`, `config.local.json`, and `data/`. Run `uv lock`, `uv sync --locked --all-extras`, and `uv run --locked --all-extras pytest -q`.

## Limits

Full DNSSEC wildcard, DNAME and NSEC3 opt-out validation is not implemented. DDR does not modify OS DNS settings; TLS verification is not a DNS transaction. Real QUIC, Windows/macOS, browser HTTP/SSE, router hardware, Telegram/Grafana, external DNS leak and portable builds require additional validation. Availability is sampled, not a contractual time-based SLA. SUPERSEDED means a stale attempt was ignored, not delivery confirmation. Webhook and Telegram receivers may see duplicates.
