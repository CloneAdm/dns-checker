# Isolated testing and CI (34.5.18)

Candidate 34.5.18: Incident notes reject nonprintable Unicode, including bidi controls; corrupt state prevents transition writes. Three regressions. Minimum 514 tests.

Candidate 34.5.17: SSE bounds text metadata and projects only allowed row fields, excluding arbitrary data. Two regressions. Minimum 511 tests.

Candidate 34.5.16: History uses deterministic UTC and UUID ordering on tied timestamps, consistent with latest report selection. One regression. Minimum 509 tests.

Candidate 34.5.15: History pruning validates retention type and range before DELETE; three regressions. Minimum 508 tests.

Candidate 34.5.14: Single and latest report reads cross-check JSON and SQLite metadata. Two regressions. Minimum 505 tests.

Candidate 34.5.13: Local report persistence checks structural complexity before serialization; rejects excessively wide structures. One regression. Minimum 503 tests.

Candidate 34.5.12: Incidents use the same normalized DNS identities, preventing false IPv6 changes and events from ambiguous records. Two regressions. Minimum 502 tests.

Candidate 34.5.11: Historical comparison canonicalizes resolver and answer addresses and rejects ambiguous addresses or wrong address family. Three regressions. Minimum 500 tests.

Candidate 34.5.10: Local network snapshots validate timezone and type of an explicit CapturedUTC while retaining compatibility with older snapshots without it. Three regressions. Minimum 497 tests.

Candidate 34.5.9: Local inventory checks cancellation between system commands, DNS and interfaces; no next collection after stop. Two regressions. Minimum 494 tests.

Candidate 34.5.8: UDP and TCP observers respect inherited and explicit stop before bind; interrupted windows are reported explicitly. Two regressions. Minimum 492 tests.

Candidate 34.5.7: Shared TCP DNS reading checks cancellation and deadline after each recv, including the final chunk; two regressions. Minimum 490 tests.

Candidate 34.5.6: Agent matrix excludes future timestamps and explicitly reports truncation beyond 50 agents. Two regressions. Minimum 488 tests.

Candidate 34.5.5: Agent comparisons normalize IPv6 resolver and answer addresses; ambiguous addresses, families and statuses cannot produce false SAME or DIFFERENT. Two regressions. Minimum 486 tests.

Candidate 34.5.4: Agent matrix bounds SQLite JSON retrieval and cross-checks indexed counters; corrupted reports are excluded from comparisons. Two regressions. Minimum 484 tests.

Candidate 34.5.3: Bound test snapshot manifest size and entries; reject parent-directory spelling collisions before copying. Two regressions. Minimum 482 tests.

Candidate 34.5.2: Portable smoke runs from a separate empty working directory, fails immediately for empty or mismatching version and checks web --help. Minimum 480 tests.

Candidate 34.5.1: Hosted Linux and portable Linux builds use explicit Ubuntu 24.04 LTS rather than floating ubuntu-latest after an external apt 403 on 26.04. No weakened tests. Minimum 479 tests.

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
