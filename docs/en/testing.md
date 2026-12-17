# Isolated testing and CI (45.21.0)

45.21.0: Integration acceptance: strict JUnit structure, explicit policy flags and bounded name lists before report access. Eight cycle regressions are required across all OSes. Minimum 1272 tests.

45.20.0: Heartbeat and collector validate network budgets before client setup, account for setup and response completion, and require explicit acknowledgement flags. Minimum 1260 tests.

45.19.0: Operations center uses the same queue metadata rules as claims, bounded streaming reads, and explicit invalid timestamp counts. Minimum 1248 tests.

45.18.0: Diagnostic lab validates DoH URLs and explicit audit opt-in, bounds benchmark jobs and discards late/invalid samples. Minimum 1241 tests.

45.17.0: Network snapshot health consistency, aggregate address budget and cancellation during validation. Legacy incident regression now checks rejected corrupt history and unchanged row count. Minimum 1231 tests.

45.16.0: Route evidence rejects oversized output and marks shared TTL gaps as partial; bounded MTR and route indexing. Minimum 1224 tests.

45.15.0: Router Lite bounded regular-file reads, portable IP constraints, address budgets and relay identity validation. Minimum 1218 tests.

45.14.0: Agent matrix separates interface contexts and requires canonical received timestamps. Minimum 1211 tests.

45.13.0: Incident action integrity: validate revision, state, canonical UTC and note before reading or transitioning. Minimum 1206 tests.

45.12.0: queue metadata, attempt ceilings and unsent lease restoration; minimum 1201 tests.

45.11.0: minimum 1192 tests. Shared DNS deadline, cancellation before system discovery, PMTU regression setup fix; CI and manual Windows verification remain mandatory.

45.10.0: TUI task cancellation contract, discard late results and validate integer fields. Minimum 1180 tests; CI and manual Windows verification pending.

45.9.0: SSE slot lifecycle, database error frames and collector Content-Length validation. Minimum 1172 tests; CI and manual Windows verification pending.

45.8.0: legacy DNSSEC cancellation regression now checks explicit Cancelled; PMTU rejects post-cancellation and invalid measurements. Minimum 1166 tests; CI and manual Windows verification pending.

45.7.0: cancellation before atomic schedule replacement, bounded web editor reads and measurement preparation. Minimum 1159 tests; CI and manual Windows verification pending.

45.6.0: availability separates rule evaluation errors from invalid payloads; canonical UTC coverage and consistent DNS evidence for ICMP/TCP PASS. Minimum 1154 tests; CI and manual Windows verification pending.

45.5.0: DNSSEC cancellation, bounded DS anchors, matching complete responses and deadlines. Minimum 1147 tests; CI and manual Windows verification pending.

45.4.0: one DDR deadline for connection, TLS and DNS; cancellation at QUIC stream boundaries. Minimum 1141 tests; CI and manual Windows verification pending.

45.3.0: DoQ/H3 and DDR HTTP/2 enforce deadlines, cancellation and complete matching responses. Minimum 1133 tests; CI and manual Windows verification pending.

45.2.0: strict DNS Trace question/class, incomplete and ambiguous answers, deadline and cancellation. Minimum 1120 tests; CI and manual Windows verification pending.

45.1.0: transport comparison distinguishes observed from legacy protocols, returning INCONCLUSIVE for unknown context; cancellation is checked before iteration. Minimum 1110 tests; CI and manual Windows verification pending.

45.0.1: fixed Windows file-change test simulation; four portable signature fields are tested instead of optional ctime. Minimum 1099 tests; CI and manual Windows verification pending.

45.0.0: release file snapshots include POSIX ctime while preserving Windows lstat/fstat compatibility. Invalid byte limits fail before I/O. This is change detection, not file locking. Minimum 1096 tests; CI and manual Windows verification pending.

44.9.0: all evidence archives are preflighted before JUnit extraction; missing, redirected, wrong-size files and duplicate IDs are rejected. Minimum 1090 tests; CI and manual Windows verification pending.

44.8.1: explicit hosted CI regression list synchronized with policy. The evidence builder validates manual Windows claims before opening reports; the auditor repeats validation. Minimum 1084 tests; CI and manual Windows verification pending.

44.8.0: the public ZIP builder compiles Python files from the trusted source snapshot without execution or pyc output. The full manifest is checked on every OS. Minimum 1079 tests; CI and manual Windows verification pending.

44.7.1: restored release_verify.py after the 44.7.0 syntax failure. Strict uv.lock verification retained; five additional regression cases. Minimum 1074 tests; CI and manual Windows verification pending.

44.7.0: Strict source ZIP verification checks canonical self-package metadata in uv.lock: one dns-checker entry with matching version and local virtual source, bounded lock size. Metadata validation is not a substitute for uv lock --check. Seven regression cases.

44.6.0: Repair observed CI fixture failures: synthetic JUnit tracks the current policy floor rather than a fixed size; expose MINIMUM_TESTS and add two threshold regressions. Real gate remains strict.

44.5.0: Evidence schema 4 combines verified JUnit and portable ZIPs for all three OSes; validates names, nine unique artifact IDs, sizes and SHA-256 before acceptance. Nine regression cases.

For a complete local bundle, place all nine original ZIPs next to the manifest and use `release_evidence.py ... --artifacts artifacts.json --portable`; `release_gate.py ... --require-portable` requires schema 4. Hashes do not replace trusted provenance or manual TUI testing.

44.4.0: Portable artifacts: bind three platform ZIPs to a successful CI attempt, validate OS/arch and artifact identities, stream SHA-256 and size without extracting or executing binaries; attempt-specific workflow names. Thirteen regression cases.

44.3.0: Evidence schema 3 verifies JUnit directly from GitHub ZIPs with artifact IDs, sizes, SHA-256 and XML/inventory checks; assembler supports --artifacts. Eight regression cases.

Place downloaded ZIPs with original artifact names next to the manifest, export the full artifacts JSON listing, and pass `--artifacts artifacts.json` to release_evidence.py. Verify with `release_gate.py ... --require-artifacts` to reject legacy evidence without ZIPs.

44.2.0: Bind six JUnit artifacts to commit, repository, run and attempt; attempt-specific artifact names; 12 regression cases. Minimum 1030 tests; native CI and manual Windows verification pending.

Candidate 44.1.0: Verify downloaded JUnit ZIP size and GitHub SHA-256, single results.xml, exact stream/CRC/content hash, bounded reading and no-overwrite atomic export. Twelve regression cases. Minimum 1018 tests; native CI and manual Windows verification pending.

For verified XML export: `python release_artifacts.py junit.zip --bytes <size_in_bytes> --sha256 <digest without sha256:> --output junit-ubuntu-latest-3.13.xml`. Obtain metadata for the exact run from trusted GitHub REST.

Candidate 44.0.0: Offline gate requires matching Python test inventories within each OS and reports cross-OS differences without disallowing platform-specific collection. Three regression cases. Minimum 1006 tests; native CI and manual Windows verification pending.

Candidate 43.9.0: JUnit canonical identities, skip-policy collision rejection and order-independent test inventory SHA-256. Six regression cases. Minimum 1003 tests; native CI and manual Windows verification pending.

Candidate 43.8.0: Agent matrix validates unique IP counts, excludes scoped resolvers and unknown wire transports, prevents SAME with partial coverage while retaining confirmed divergence. Nine regression cases. Minimum 997 tests; native CI and manual Windows verification pending.

Candidate 43.7.0: Align collector wire IP validation with DNS analyzer, reject empty transports and inconsistent optional status counts. Eleven regression cases. Minimum 988 tests; native CI and manual Windows verification pending.

Candidate 43.6.0: Export DNS uncertainty reason codes and cohort counts, prevent global SAME across conflicting transport cohorts, preserve partial coverage on confirmed differences. Four regression cases. Minimum 977 tests; native CI and manual Windows verification pending.

Candidate 43.5.0: Require named critical regressions in local, Docker and hosted CI, including DNS and Windows snapshot fixes. Three policy regression cases. Minimum 973 tests; native CI and manual Windows verification pending.

Candidate 43.4.0: Unify DNS comparison across report and console with observed/requested provenance, unknown Auto and SYSTEM handling, and complete cohort coverage. Nine regression cases. Minimum 970 tests; native CI and manual Windows verification pending.

Candidate 43.3.0: Repair observed CI failures: Windows/Python 3.13-compatible snapshot signatures, independent DNS agreement evidence, incomplete observations and six regression tests. Minimum 961 tests; native CI and manual Windows verification pending.

Candidate 43.2.0: Collection resource preflight: bounded iterable consumption, regular file and aggregate physical byte budget before decompression, verified size comparison and changed archive rejection. Seven regression cases. Minimum 955 tests; native CI and manual Windows verification pending.

Candidate 43.1.0: Source release collections schema 2: manifest and source-tree hashes for every ZIP, strict revalidation, no legacy fallback in source mode. Six regression cases. Minimum 948 tests; native CI and manual Windows verification pending.

Build strict source collections with `python release_build.py --collection manifest.json --base 42.2.0 --source <ZIP> ...`; verify with `python release_collection.py manifest.json --source --sha256 <trusted SHA256>`. Legacy archives remain supported only in legacy mode.

Candidate 43.0.0: Verifiable public source ZIP inventory: exact source manifest and uv.lock membership, streaming member SHA-256, canonical tree digest independent of compression. Public builder uses strict source verification. Eight regression cases. Minimum 942 tests; native CI and manual Windows verification pending.

Strict source verification: `python release_verify.py archive.zip --source --sha256 <trusted SHA256>`. Tree digest covers paths, lengths and content hashes; it does not authenticate provenance or validate lock semantics.

Candidate 42.9.0: Strict JSON boundary: UTF-8 bytes only, explicit input types and pre-parse bounds, stable regular-file reads without redirection, local UTF-8 BOM preserved. Ten regression cases. Minimum 934 tests; native CI and manual Windows verification pending.

Candidate 42.8.0: Source snapshot consistency: stable manifest reads, ctime and redirection checks, no-follow opening where available, chunk cancellation and final revalidation of every source. Six regression cases. Minimum 924 tests; native CI and manual Windows verification pending.

Candidate 42.7.0: Evidence manifest schema 2 persists repository, attempt and three portable job IDs; validates uniqueness across all jobs and expected repository. Legacy evidence explicitly lacks portable data. Eight regression cases. Minimum 918 tests; native CI and manual Windows verification pending.

Candidate 42.6.0: Build release evidence from GitHub REST exports: repository, branch, commit and attempt consistency, six test and three portable jobs, JUnit hashes, revalidation before atomic publication. Twelve regression cases. Minimum 910 tests; native CI and manual Windows verification pending.

Export the workflow run and complete jobs list from GitHub REST (per_page=100), place six extracted JUnit files in the output directory, and complete manual.json after real manual testing. Run `python release_evidence.py --run run.json --jobs jobs.json --manual manual.json --output <directory>/manifest.json --repo CloneAdm/dns-checker --commit <sha>`. A single complete successful attempt is required; exports alone do not authenticate evidence.

Candidate 42.5.0: Offline evidence enforces named critical tests, Linux-specific coverage, workflow-policy drift checks and Python 3.10-compatible fractional timestamps. Nine regression cases. Minimum 898 tests; native CI and manual Windows verification pending.

Candidate 42.4.0: JUnit gate hardening: bounded tree depth and nodes, namespace rejection, canonical counters, indexed required tests, stable file reads and cooperative cancellation. Eight regression cases. Minimum 889 tests; native CI and manual Windows verification pending.

Candidate 42.3.0: Release evidence timestamps: Python 3.10-compatible UTC Z and offsets, strict timestamp grammar, future manual evidence rejected before reading reports. Eight regression cases. Minimum 881 tests; native CI and manual Windows verification pending.

Candidate 42.2.0: Offline release evidence gate: six successful matrix jobs tied to one commit, independently pinned manifest and JUnit hashes, strict skip policy, manual Windows checklist tied to the same commit. Consistency checks, not external authenticity. Twelve regression cases. Minimum 873 tests; native CI and manual Windows verification pending.

Verify a local evidence bundle with `python release_gate.py <directory>/manifest.json --commit <40-hex> --sha256 <64-hex>`. Manifest: schema=1, version, commit, run_id, workflow_conclusion=success, jobs (os, python, job_id, conclusion=success, report_sha256), manual_windows (commit, version, checked_utc, checks: launch/navigation/resize/exit/plain_fallback). Six sibling `junit-<os>-<python>.xml` files are required. Confirm the trusted hash and actual CI results independently.

Candidate 42.1.0: HTTP notification reliability: strict aggregate webhook schema, bounded configuration, Retry-After delta/date and no forced bypass, Telegram requires HTTP 200. Ten regression cases. Minimum 861 tests; native CI and manual Windows verification pending.

Candidate 42.0.0: Shared durable notification guard: agent and destination rechecked within claim transaction, retry metadata validation, stable ordering, cancelled unsent claims restored without losing messages. Ten regression cases. Minimum 851 tests; native CI and manual Windows verification pending.

Candidate 41.9.0: Heartbeat and inventory: invalid/future timestamp accounting, cancellable expected-agent sampling, deadline at headers, cancelled acknowledgements never counted. Seven regression cases. Minimum 841 tests; native CI and manual Windows verification pending.

Candidate 41.8.0: Agent matrix: bounded aggregation, validated timestamps and counters, observed versus inferred provenance, unresolved SYSTEM/Auto excluded. Seven regression cases. Minimum 834 tests; native CI and manual Windows verification pending.

Candidate 41.7.0: Incident lifecycle: state snapshots, optimistic revision guard within a transaction, idempotent no-op, cancellation rollback and bounded revision-aware history. Ten regression cases. Minimum 827 tests; native CI and manual Windows verification pending.

Candidate 41.6.0: DNS incident evidence integrity: domain, context, counters and canonical addresses checked; determinate versus unknown responses separated; no false recovery from incomparable baselines; cancellation before persistence. Ten regression cases. Minimum 817 tests; native CI and manual Windows verification pending.

Candidate 41.5.0: Collector HTTP boundary: bounded URL length, reject ambiguous paths and repeated encoding, preserve base prefixes, cancellation and total deadline checked at response headers with or without acknowledgement. Nine regression cases. Minimum 807 tests; native CI and manual Windows verification pending.

Candidate 41.4.0: SQLite report comparison: summary consistency, context changes even with unchanged answers, coverage, unknown comparisons and confirmed IP-change count, cancellation. Nine regression cases. Minimum 798 tests; native CI and manual Windows verification pending.

Candidate 41.3.0: Robust DNS grouping: unknown and conflicting repeated measurements cannot vote, malformed statuses do not crash, wire addresses exclude local scope IDs, cooperative cancellation. Nine regression cases. Minimum 789 tests; native CI and manual Windows verification pending.

Candidate 41.2.0: Transport and file-history comparison: canonical keys with ports, ambiguous rows excluded, actual transports and context surfaced, strict bounded JSON history (500 files), confirmed IP changes separated from context changes. Ten regression cases. Minimum 780 tests; native CI and manual Windows verification pending.

Candidate 41.1.0: DNS answer group overhaul: canonical IPv4/IPv6, family/status consistency, explicit invalid observations, conflicting duplicate resolvers excluded from comparisons, requested and actual transport cohorts. Ten regression cases. Minimum 770 tests; native CI and manual Windows verification pending.

Candidate 41.0.0: Collection manifest builder: semantic version ordering, archive name/version/size/hash verification, aggregate budget, serialized manifest revalidation, atomic no-overwrite publication. Ten regression cases. Minimum 760 tests; native CI and manual Windows verification pending.

Build a manifest with `python release_build.py --collection <directory>/manifest.json --base 40.4.0 <directory>/dns-checker-public-v40.5.0.zip ...`. All ZIPs must be siblings of the manifest. Distribute the manifest hash via an independent trusted channel.

Candidate 40.9.0: Local public source ZIP builder: manifest-only source snapshot and uv.lock, canonical member ordering and metadata, version and integrity validation, atomic no-overwrite publication and failure cleanup. Ten regression cases. Minimum 750 tests; native CI and manual Windows verification pending.

Build a local ZIP candidate with `python release_build.py --output-dir <existing-directory>`. No tag is created and CI is not certified. Byte reproducibility requires identical source bytes and zlib.

Candidate 40.8.0: Exact ZIP member validation: bounded streaming DEFLATE, mandatory end-of-stream, no trailing or truncated compressed data, actual output size and CRC, cooperative cancellation without whole-member allocation. Ten regression cases. Minimum 740 tests; native CI and manual Windows verification pending.

Candidate 40.7.0: Bounded stable archive and manifest reads, regular-file checks, chunk-level cancellation, 500 MB collection budget, independent hash/result consistency and final cancellation. Nine regression cases. Minimum 730 tests; native CI and manual Windows verification pending.

Candidate 40.6.0: Strict ZIP layout: single central directory, no prefixes, trailers, hidden gaps or duplicate offsets, validated streamed data descriptors; ordinary ZIP comments preserved. Ten regression cases. Minimum 721 tests; native CI and manual Windows verification pending.

Candidate 40.5.0: Isolated test snapshots: per-file and aggregate size limits, regular single-link sources, source identity and consistency checks, staged publication and cleanup on failure, no overwrite of a nonempty target. Eight regression cases. Minimum 711 tests; native CI and manual Windows verification pending.

Candidate 40.4.0: Agent matrix: comparable actual transport and endpoint cohorts, coverage and missing agents; eight regression cases. Minimum 703 tests; native CI and manual Windows verification pending.

Candidate 40.3.0: Declarative rule extensions: dns-p95-ms nearest rank over positive answers, http-max-ms and tls-min-days, shared canonical DNS evidence validation and cached evidence, UNKNOWN for missing measurements; 12 regressions. Minimum 695 tests; native CI and manual Windows verification pending.

Candidate 40.2.0: Availability evidence mode: CLI/API verification, payload and index checks, separate verified DNS totals and unassessed reports, verified slots and observation-window edges without SLA extrapolation; eight regressions. Minimum 683 tests; native CI and manual Windows verification pending.

Candidate 40.1.0: Fix CI-detected dashboard filter regression: bounded escaped literal search preserves compatibility, strict API remains; canonical cursors and stable pages under new inserts; nine regressions. Minimum 675 tests; native CI and manual Windows verification pending.

Candidate 40.0.0: Cross-platform network inventory: gateway family and output limits, partial interface failures, DNS normalization, validated routing tables and dedicated route metric changes; ten regressions. Minimum 666 tests; native CI and manual Windows verification pending.

Candidate 39.9.0: Route analysis: canonical IPv4/IPv6 identities, ambiguous-pair exclusion, observed coverage and target visibility, RTT medians for unchanged IP sets, HTML response loss and coverage warnings; eight regressions. Minimum 656 tests; native CI and manual Windows verification pending.

Candidate 39.8.0: New tools db-export command: atomic local JSONL, filters, row and 32 MiB budgets, metadata by default, explicit --include-payload, indexed validation, cancellation and cleanup; ten regressions. Minimum 648 tests; native CI and manual Windows verification pending.

Candidate 39.7.0: Keyset-paginated history: indexed time/UUID cursor, filters, history API and HTML navigation, explicit corrupt cursor handling; ten regressions. Minimum 638 tests; native CI and manual Windows verification pending.

Candidate 39.6.0: Scheduler resilience: isolated serial and parallel plans, strict modes and opt-in probes, cancellable load and persistence, no retention cleanup after cancellation; ten regressions. Minimum 628 tests; native CI and manual Windows verification pending.

Candidate 39.5.0: Operational snapshot: one read transaction for reports, queues and agents, redacted delivery health counts, invalid state detection, bounded configured agent sampling and timestamp normalization; eight regressions. Minimum 618 tests; native CI and manual Windows verification pending.

Candidate 39.4.0: HTTP dashboard and ingest hardening: unambiguous Basic auth, body header limits, strict report envelopes, threadpool parsing, corrupt HTML row exclusion and schedule content encoding validation; 12 regressions. Minimum 610 tests; native CI and manual Windows verification pending.

Candidate 39.3.0: SQLite history integrity: verify indexed UUID replays and incident baselines, cancellable validation and reads, normalized serialization failures, trusted schema disabled; nine regressions. Minimum 598 tests; native CI and manual Windows verification pending.

Candidate 39.2.0: honor cancellation throughout collector report validation. Minimum 589 tests; native CI and manual Windows verification pending.

Candidate 39.1.0: validate incoming network interface metadata. Minimum 587 tests; native CI and manual Windows verification pending.

Candidate 39.0.0: make limited SQLite audit order deterministic. Minimum 585 tests; native CI and manual Windows verification pending.

Candidate 38.9.0: audit persisted agent and profile identities. Minimum 584 tests; native CI and manual Windows verification pending.

Candidate 38.8.0: roll back report persistence when cancelled before commit. Minimum 582 tests; native CI and manual Windows verification pending.

Candidate 38.7.0: mark corrupt Prometheus counters unknown. Minimum 581 tests; native CI and manual Windows verification pending.

Candidate 38.6.0: exclude invalid Prometheus label identities. Minimum 579 tests; native CI and manual Windows verification pending.

Candidate 38.5.0: honor cancellation in direct collector send. Minimum 578 tests; native CI and manual Windows verification pending.

Candidate 38.4.0: propagate cancellation through collector outbox delivery. Minimum 577 tests; native CI and manual Windows verification pending.

Candidate 38.3.0: bound and cross-check collector outbox report reads. Minimum 575 tests; native CI and manual Windows verification pending.

Candidate 38.2.0: require UTF-8 collector acknowledgement. Minimum 573 tests; native CI and manual Windows verification pending.

Candidate 38.1.0: reject ambiguous collector destinations. Minimum 571 tests; native CI and manual Windows verification pending.

Candidate 38.0.0: require boolean consent flags for scheduled delivery. Minimum 566 tests; native CI and manual Windows verification pending.

Candidate 37.9.0: propagate scheduled stop into notification delivery context. Minimum 564 tests; native CI and manual Windows verification pending.

Candidate 37.8.0: check Telegram cancellation after queue claim. Minimum 562 tests; native CI and manual Windows verification pending.

Candidate 37.7.0: honor cancellation while streaming Telegram acknowledgement. Minimum 561 tests; native CI and manual Windows verification pending.

Candidate 37.6.0: check webhook cancellation before opening HTTP client. Minimum 560 tests; native CI and manual Windows verification pending.

Candidate 37.5.0: reject ambiguous webhook destinations. Minimum 559 tests; native CI and manual Windows verification pending.

Candidate 37.4.0: validate snapshot comparison envelopes and cancellation. Minimum 554 tests; native CI and manual Windows verification pending.

Candidate 37.3.0: reject existing snapshot destination before inventory. Minimum 550 tests; native CI and manual Windows verification pending.

Candidate 37.2.0: propagate cancellation across rule evaluation. Minimum 549 tests; native CI and manual Windows verification pending.

Candidate 37.1.0: honor cancellation before reading rule metadata. Minimum 547 tests; native CI and manual Windows verification pending.

Candidate 37.0.0: reject invalid availability domains before SQLite. Minimum 546 tests; native CI and manual Windows verification pending.

Candidate 36.9.0: validate explicit availability time. Minimum 544 tests; native CI and manual Windows verification pending.

Candidate 36.8.0: honor cancellation before heartbeat persistence. Minimum 541 tests; native CI and manual Windows verification pending.

Candidate 36.7.0: validate explicit heartbeat inventory time. Minimum 540 tests; native CI and manual Windows verification pending.

Candidate 36.6.0: exclude invalid agent identities from matrix output. Minimum 537 tests; native CI and manual Windows verification pending.

Candidate 36.5.0: reject malformed matrix domains before SQLite. Minimum 536 tests; native CI and manual Windows verification pending.

Candidate 36.4.0: honor cancellation while processing JSON object pairs. Minimum 534 tests; native CI and manual Windows verification pending.

Candidate 36.3.0: bound pending strict JSON nodes before expansion. Minimum 533 tests; native CI and manual Windows verification pending.

Candidate 36.2.0: honor cancellation throughout agent matrix aggregation. Minimum 532 tests; native CI and manual Windows verification pending.

Candidate 36.1.0: integrate bounded snapshot manifest and directory collision checks. Minimum 530 tests; native CI and manual Windows verification pending.

Candidate 36.0.0: integrate incident notes and lifecycle validation. Minimum 528 tests; native CI and manual Windows verification pending.

Candidate 35.9.0: integrate network snapshot timestamp validation. Minimum 525 tests; native CI and manual Windows verification pending.

Candidate 35.8.0: integrate local network inventory cancellation. Minimum 522 tests; native CI and manual Windows verification pending.

Candidate 35.7.0: integrate observer deadline and inherited cancellation. Minimum 520 tests; native CI and manual Windows verification pending.

Candidate 35.6.0: integrate SSE metadata bounds and projection. Minimum 516 tests; native CI and manual Windows verification pending.

Candidate 35.5.0: integrate parallel history, report and incident safeguards. Minimum 514 tests; native CI and manual Windows verification pending.

Candidate 35.4.0: integrate bounded canonical agent matrix. Minimum 502 tests; native CI and manual Windows verification pending.

Candidate 35.3.1: repair three CI regressions without weakening CSP, domain validation or cancellation. Minimum 496 tests; native CI and manual Windows verification pending.

Candidate 35.3.0: Local report validation rejects empty domains and control characters before SQLite writes. Three regressions. Minimum 496 tests.

Candidate 35.2.0: HTTP/TLS probes do not fall back to an unbound connection when interface binding fails and respect cancellation. Two regressions. Minimum 493 tests.

Candidate 35.1.0: Agent inventory respects cancellation, excludes malformed agent names and reports how many sampled names were rejected. Two regressions. Minimum 491 tests.

Candidate 35.0.0: Availability aggregation respects cancellation before SQL and between observations, rejecting bool and fractional periods. Two regressions. Minimum 489 tests.

Candidate 34.9.0: SQLite inspection and audit observe cancellation before opening and between checks/rows. Two regressions. Minimum 487 tests.

Candidate 34.8.0: Strict JSON checks cancellation before reads and while traversing; invalid read limits are rejected. Two regressions. Minimum 485 tests.

Candidate 34.7.0: TUI profile validation preserves a diagnostic ValueError even when CLI stderr is empty. One regression. Minimum 483 tests.

Candidate 34.6.0: Shared CLI/TUI HTTP URL validation rejects invalid ports, control characters and empty credentials; four regressions. Minimum 482 tests.

Candidate 34.5.0: portable builds on main and release/* after successful hosted tests, version agreement and --help smoke check; minimum 478 tests.

Candidate 34.4.0: Cross-platform CI explicitly requires key new regressions in addition to the overall count; the list is protected by a test. Minimum 477 tests.

Candidate 34.3.0: Rule-based availability cross-checks JSON domain and counters against the SQLite index; inconsistent reports become UNKNOWN. Two regressions. Minimum 476 tests.

Candidate 34.2.0: Collector rejects numeric and boolean IP values in ICMP and TCP rows; two regressions. Minimum 474 tests.

Candidate 34.1.0: Telegram reads at most 64 KiB of uncompressed UTF-8 JSON with duplicate-key and deadline checks; HTTP 429 retains bounded retry_after. Three regressions. Minimum 472 tests.

Candidate 34.0.0: Webhook checks HTTP status without downloading an unbounded response body; signature and idempotency preserved. One regression. Minimum 469 tests.

Candidate 33.9.0: Webhook and Telegram queues bound SQLite body retrieval before decoding and refuse corrupt or oversized records. Two regressions. Minimum 468 tests.

Candidate 33.8.0: DDR DoQ checks cancellation before network activity, after TLS and before confirming a response; Cancelled no longer becomes DNS_ERROR. Two regressions. Minimum 466 tests.

Candidate 33.7.0: DDR HTTP/2 recomputes the remaining deadline after sending and rejects responses past the deadline. One regression. Minimum 464 tests.

Candidate 33.6.0: Both schedulers validate unique names and intervals for direct API calls; prevent counter collisions and uncontrolled loops. Four regressions. Minimum 463 tests.

Candidate 33.5.0: Check explicit and inherited cancellation before scheduled report persistence; stop subsequent delivery after successful persistence. Two regressions. Minimum 459 tests.

Candidate 33.4.0: Isolated test snapshot rejects Windows device names, local caches, SQLite WAL/SHM and ambiguous Unicode paths. Five regressions. Minimum 457 tests.

Candidate 33.3.0: ZIP and release collection verification cooperates with cancellation, including streamed CRC verification. Two regressions. Minimum 452 tests.

Candidate 33.2.0: Heartbeat loop propagates explicit stop to send and does not count an interrupted send as completed. One regression. Minimum 450 tests.

Candidate 33.1.0: Router Lite import cooperates with cancellation and rejects ambiguous packet-loss syntax. Two regressions. Minimum 449 tests.

Candidate 33.0.0: Rule-based availability bounds JSON at the SQLite read boundary; oversized or corrupt reports count as UNKNOWN. One regression. Minimum 447 tests.

Candidate 32.9.0: SSE validates counter types and bounds server-side; corrupt rows produce an explicit invalid snapshot instead of broken streams or misleading totals. Two regressions. Minimum 446 tests.

Candidate 32.8.0: Scheduled backup propagates explicit cancellation into copy and rotation instead of only inter-cycle waits; one regression. Minimum 444 tests.

Candidate 32.7.0: DDNS loop stops with status 130 and uses interruptible waiting when a stop event exists; two regressions. Minimum 443 tests.

Candidate 32.6.0: Core DNS exchange checks cancellation before and after each transport, propagates Cancelled and prevents further queries after stop; two regressions. Minimum 441 tests.

Candidate 32.5.0: Public IP probe validates the complete body within 256 bytes, rejects compression and respects cancellation/deadline; three regressions. Minimum 439 tests.

Candidate 32.4.0: Synchronize task cancellation with start and terminal state; late cancellation does not change the completed task flag. One regression. Minimum 436 tests.

Candidate 32.3.0: Shared TUI validator rejects unsupported group, record type, transport and route mode before mutating settings; four regressions. Minimum 435 tests.

Candidate 32.2.0: DNS row CSV export publishes atomically without overwrite, cleans up on failure and preserves the explicit domain; two regressions. Minimum 431 tests.

Candidate 32.1.0: Restore unexpected-skip diagnostic priority without weakening passing-test floor; one regression. Minimum 429 tests.

Candidate 32.0.9: normalized JUnit identities and explicit passing-test floor. Minimum 428 tests; new CI required.

Candidate 32.0.8: Isolated snapshot validates the entire manifest before copying and rejects noncanonical names, case collisions and duplicate uv.lock; five regression cases. Minimum 426 tests; new CI required.

Candidate 32.0.7: CMS checks the actual OpenSSL 3 executable and bounds verified XML reads to the input length; two regression cases. Minimum 421 tests; new CI required.

CI 32.0.5: four Linux/macOS jobs passed; Windows 3.10 had 407 passing tests and six allowed skips, then a CP1252 CLI failure; Windows 3.13 had 406 passing tests, one DDR HTTP/2 failure and six allowed skips. Candidate 32.0.6 fixes CLI output and a potential TLS fixture close race, with six additional regression cases (minimum 419). New CI is required.

Candidate 32.0.5 fixes explicit UTF-8 reads in Windows tests and requires OpenSSL 3 before pytest. CI 32.0.4: Windows 3.10 had 396 passed, 8 failed, 9 skipped; Windows 3.13 had 397 passed, 7 failed, 9 skipped. The DDR HTTP/2 failure remains undiagnosed; the assertion now includes the result.

In 32.0.4 browser waits use locator assertions without string eval; the application CSP is unchanged. The disposable Docker suite disables the pytest cache, not JUnit or the strict gate. The 32.0.3 Docker run reported 410 passed, one CSP-related test failure and zero skips; the new minimum is 413 tests.

The corrected 32.0.4 build installs `libatomic1` in the test and runner images before Playwright starts. If `libatomic.so.1` is missing, update the source files and rerun the Docker suite; no host installation is required. Python dependencies are cached separately, and `python -m playwright --version` checks the bundled driver before Chromium installation. This is a driver preflight, not a browser test result.

Run `uv lock` first and commit the resulting lock. On Windows run `./test.ps1 -Quick`, `-Full`, `-Docker` or `-Clean`; on Unix run `bash test.sh quick`, `full`, `docker` or `clean`. Quick permits skips and is not a release gate. Full uses `.venv-test`, project-local Chromium, and requires native OpenSSL 3 (PATH or `.tools/openssl/bin`), plus platform tools/browser libraries. On Windows prefer the Docker Linux suite and hosted Windows CI rather than global installations. Clean removes only the dedicated test environment/browser cache; reports and live settings are preserved.

Docker copies the explicit `test-source-files.txt` manifest and current lock into a temporary source directory (update the manifest when adding source files). It does not copy live config, secrets or database. Build fetches dependencies. The test container is unprivileged, network-isolated at runtime with loopback, no host mounts, CPU/memory/PID limits; it is removed after the run and the image remains cached. JUnit reports are saved under `.test-results/`. This is not a security sandbox for arbitrary trusted local Python code.

Hosted Actions run Linux, Windows, macOS on Python 3.10 and 3.13; require current lock, all extras, Chromium, and OpenSSL. Linux requires zero skips; Windows permits only six named POSIX/Linux cases and macOS three Linux cases. Portable builds are triggered after the hosted matrix succeeds on main or release/* (not pull requests) and are artifacts, not releases. No tag until the checks and real Windows terminal smoke test pass. OS packages and image tags are not fully digest pinned.

**Never register a persistent self-hosted runner on a public repository.** Stop and remove that registration first; workflow conditions are not a trust boundary. Keep ZEON unchanged. Use a trusted private repository and a fresh registration/volume; label `dns-checker`, repository Actions variable `ENABLE_PRIVATE_RUNNER=1`. `Dockerfile.runner` extends the existing Ubuntu 24.04 runner image with uv, BusyBox and browser runtime libraries outside `/home/runner`. Build using the actual base image digest, then use `compose.runner.override.yaml` with the existing Compose file and a separate project name/volume. Do not mount the Docker socket or use privileged mode. The private workflow runs directly inside the runner container as a supplemental strict Linux check; the hosted matrix remains required. See [Russian setup](../ru/testing.md) for detailed commands. Actual container builds and hosted runs must be validated before claiming release readiness.
