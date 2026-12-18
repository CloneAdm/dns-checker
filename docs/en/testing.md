# Isolated testing and CI (32.0.76)

32.0.76 requires canonical bounded suite counters and expands exact required regression identities from 10 to 20. Minimum 934 tests.

32.0.75 limits UTF-8 snapshot writes to the same 1000000-byte budget as reads and checks cancellation between encoded chunks. Minimum 925 tests.

32.0.74 bounds the aggregate interface and DNS address count to 10000 in snapshot validation, capture and comparison. Minimum 921 tests.

32.0.73 validates reported macOS default destination, mask and flags when present; rejected routes do not masquerade as direct routes. Minimum 916 tests.

32.0.72 refuses unsupported Linux route types and next-hop representations instead of treating them as directly connected routes. Other inventory components survive a partial result. Minimum 903 tests.

32.0.71 avoids reaping the process-group leader while capture readers are active and stops abnormal groups before polling. Windows still terminates the direct child only. Minimum 891 tests.

32.0.70 validates central-directory entry spans, disk identifiers and local offsets before payload verification. Minimum 888 tests.

32.0.69 bounds archive reads by the manifest's exact declared size and rejects malformed pins and size arguments before opening files. Minimum 881 tests.

32.0.68 checks cooperative cancellation before archive I/O, between releases and during bounded payload validation. Minimum 871 tests.

32.0.67 rejects excessive JSON nesting before decoding and traverses decoded data with depth-bounded auxiliary storage. Invalid file limits are rejected before I/O. Minimum 867 tests.

32.0.66 validates the complete DNSSEC anchor ZIP layout and each payload before CMS verification; cancellation remains supported. Minimum 857 tests.

32.0.65 validates exact ZIP stored/deflated payload spans with bounded chunks, CRC, decompressor EOF and actual sizes. Minimum 851 tests.

32.0.64 bounds complete manifest and ZIP paths to 4096 UTF-8 bytes and 64 components before expanding ancestor prefixes. Existing component checks remain. Minimum 843 tests.

32.0.63 preserves the selected tool for failed and unavailable route commands and displays legacy failed probes lacking the tool field. Minimum 837 tests.

32.0.62 labels probe status explicitly and presents measured MTR nonresponse percentages without inferring packet loss at a downstream destination. Minimum 828 tests.

32.0.61 refuses comparison of failed route probes and parses authoritative structured output independently of the display field. Legacy and partial observations remain supported. Minimum 817 tests.

32.0.60 bounds network address and scope lengths and rejects nonprintable scopes in inventory and snapshots, retaining printable interface names with spaces. Minimum 807 tests.

32.0.59 adds cooperative cancellation during snapshot validation/comparison and marks persisted snapshots lacking capture time partial. Minimum 801 tests.

32.0.58 restores legacy snapshot reads without synthesizing missing metadata; capture remains strict. The mandatory paired-port test performs real TCP/UDP exchange rather than SO_ACCEPTCONN. Minimum 797 tests.

In 32.0.57 JUnit XML parsing bounds depth (32), nodes (100000) and cases (20000) while feeding chunks; the existing 16 MB limit and release checks remain. The minimum is 790 tests.

In 32.0.56 capture options and text codecs are validated before launch; reader construction failure terminates the child and closes both pipes. The minimum is 784 tests.

In 32.0.55 local route inventory decodes UTF-8 strictly and accepts an initial BOM; corrupt or non-text output rejects the affected component. The minimum is 776 tests.

In 32.0.54 saved network snapshots require a valid UTC timestamp and OK/PARTIAL status; existing destinations are rejected before inventory. The minimum is 770 tests.

In 32.0.53 route history validates IP tokens, bounds per-hop values, sorts observed TTLs and rejects invalid comparisons. The minimum is 759 tests.

In 32.0.52 POSIX route/inventory subprocesses use a dedicated session and terminate its process group on aborted capture. Windows still terminates the direct child only. The minimum is 749 tests.

In 32.0.51 JUnit validation indexes names and exact identities and accumulates ancestor suite counts instead of repeatedly traversing subtrees. The minimum is 746 tests.

In 32.0.50 real DNS UDP/TCP fallback and paired listener allocation are mandatory exact CI cases; retry exhaustion and socket cleanup are covered. The minimum is 740 tests.

In 32.0.49 the real UDP-to-TCP fallback test retries ephemeral port pairs when UDP is reserved; exhaustion fails the test rather than skipping it. The minimum is 735 tests.

In 32.0.48 JUnit nested markup is still rejected, with the established structure diagnostic restored. The minimum is 730 tests.

In 32.0.47 critical release regressions must match both their normalized module/class and case name. The minimum is 726 tests.

In 32.0.46 the release-gate CLI requires eight named recent regressions to pass on every platform in addition to the test count and existing skip policy. The minimum is 718 tests.

In 32.0.45 the JUnit gate rejects unknown suite children, nested result markup and invalid case names while retaining ordinary text logs and properties. The minimum is 713 tests.

In 32.0.44 Linux default-route parsing validates the address family, explicit default prefixes and table identifiers; snapshot validation shares the table policy. The minimum is 701 tests.

In 32.0.43 Windows route inventory reports PowerShell failures instead of accepting empty output, and emits an explicit JSON array for an empty result. The minimum is 689 tests.

In 32.0.42 local route inventory uses bounded subprocess capture with explicit UTF-8 decoding; overflow rejects only the affected component. The minimum is 681 tests.

In 32.0.41 snapshot comparisons normalize gateway zone spelling while preserving interface identity, reject malformed envelopes and honor cancellation. The minimum is 676 tests.

In 32.0.40 the saved-route page tolerates malformed network sections, bounds labels and explicitly displays absent hop observations. The minimum is 666 tests.

In 32.0.39 route processes receive EOF on stdin, reject invalid timeouts before launch and report an error if capture readers fail to terminate. Descendant process termination is not guaranteed. The minimum is 658 tests.

In 32.0.38 route parsers distinguish invalid diagnostic lines and malformed MTR hosts from observed unanswered hops. Successful processes without observations are PARTIAL. The minimum is 649 tests.

In 32.0.37 route subprocess capture is limited to 65536 bytes per stream while running; timeout, cancellation and output overflow stop the direct child. This is not process-tree termination. The minimum is 641 tests.

In 32.0.36 Traceroute and tracert use bounded stdout separately from diagnostic stderr; legacy route reports remain readable. The minimum is 635 tests.

In 32.0.35 a successful MTR process without parseable hops is PARTIAL; scoped source addresses are rejected before invoking commands. The minimum is 629 tests.

In 32.0.34 MTR separates JSON stdout from stderr and bounds parsing to 65536 characters and 64 hops. The minimum is 621 tests.

In 32.0.33 route probes validate parameters, source IP and cancellation before/after the subprocess. The minimum is 616 tests.

In 32.0.32 network inventory checks cancellation between sources and preserves valid components on partial errors. The minimum is 605 tests.

In 32.0.31 pinned HTTPS validates authority and IP before networking, uses a canonical IDNA host and checks cancellation between stages. The minimum is 598 tests.

In 32.0.30 snapshot comparison uses canonical route fields and validates the interface and route table. The minimum is 587 tests.

In 32.0.29 public IP probes validate HTTPS, family, timeout and cancellation before requests and after response closure. The minimum is 577 tests.

In 32.0.28 HTTP/TLS uses shared URL validation and a canonical IDNA host. Invalid ports and ambiguous authorities are rejected before networking; IPv6 URL zone identifiers are not supported. The minimum is 565 tests.

In 32.0.27 system route parsers reject malformed and oversized route lists instead of silently truncating. The minimum is 551 tests.

In 32.0.26 Quick, Full, Docker and Clean share an exclusive `.test-results/runner.lock` in the working copy. After a crash, remove it manually only after confirming that no test process remains. Never remove a live lock. The minimum is 540 tests.

In 32.0.25 JUnit skip authorization compares exact class/case pairs. The minimum is 536 tests.

In 32.0.24 Webhook and Telegram recheck delivery eligibility inside the SQLite lease transaction. The minimum is 527 tests.

In 32.0.23 the shared HTTP reader checks its budget before and after each chunk and rejects conflicting framing or declared-length overruns. The cooperative budget does not replace transport timeouts. The minimum is 515 tests.

In 32.0.22 local test execution filters inherited Python, pytest and uv execution overrides while preserving index, certificate, proxy and cache settings. Use the explicit `--python` option when needed. This is not a general secret filter or sandbox. The minimum is 510 tests.

In 32.0.21 the snapshot manifest itself is validated before reading, bounded to 256 KiB and 4096 paths; missing source files are rejected before copying. The minimum is 490 tests.

In 32.0.20 collector delivery propagates explicit and inherited cancellation while preserving confirmed deliveries and lease fencing. The minimum is 485 tests.

In 32.0.19 public ZIP verification requires exact physical entry, central-directory and EOCD boundaries without extraneous bytes. The total minimum is 479 tests.

In 32.0.18 collector acknowledgements validate Content-Length, cancellation and UUID within 16 KiB; direct Telegram uses the shared transport. The minimum is 473 tests. CI 32.0.17: Linux 466, Windows 460/6 skips, macOS 463/3 skips on each Python version, Docker 466 passed.

In 32.0.17 the Russian `--help` CP1252 crash in Windows CI is addressed. Redirected CLI output defaults to UTF-8 without changing interactive terminal settings or an explicit PYTHONIOENCODING. The total minimum is 466 tests.

In 32.0.16 notification selection excludes active leases and rate limits before applying LIMIT; five SQLite regressions. The total minimum is 462 tests.

In 32.0.15 three CI regressions from 32.0.14 are addressed: unexpected-skip diagnostics and concurrent-delivery HTTPX mocks. OpenSSL 3.5.10 provisioning succeeded on both Windows runners. The total minimum is 457 tests.

In 32.0.14 Windows CI avoids the stale Chocolatey installer URL. It uses an existing OpenSSL 3 CLI or OpenSSL 3.5.x from conda-forge in a separate temporary hosted-runner prefix. The pre-pytest version check remains mandatory. No local Windows installation changes are needed. The total minimum is 454 tests. Hosted OpenSSL 3.5.10 provisioning was verified on both Windows runners in 32.0.14 CI.

In 32.0.13 HTTP/TLS does not perform a network request if an explicitly selected source interface is unavailable, and cancellation prevents additional probes. The total minimum is 450 tests.

In 32.0.12 Telegram uses the shared bounded HTTP reader, requires HTTP 200 for acknowledgement and honors numeric Retry-After on 429. Cancellation is checked before notification requests. The total minimum is 446 tests.

In 32.0.11 heartbeat uses bounded HTTP responses and propagates loop cancellation into the request. The total minimum is 441 tests.

In 32.0.10 RIPEstat is tested with HTTP mocks: strict JSON, response budgets, BGP prefix membership, ASN validation and cancellation. The total minimum is 437 tests.

In 32.0.9 public IP responses are read completely within 256 bytes, validating HTTP 200, length, address family and cancellation. The total minimum is 432 tests.

In 32.0.8 Webhook bodies are not buffered; Telegram responses are bounded to 64 KiB and parsed strictly. Tests use local MockTransport without delivering notifications. The total minimum is 427 tests.

In 32.0.7 public ZIP verification also validates physical entry bounds and data descriptors without extraction. The total minimum is 423 tests.

In 32.0.6 the entire snapshot manifest is validated before copying: Unicode/case aliases, ambiguous paths, Windows reparse points, database sidecars and caches are rejected. JUnit bounds XML nesting, requires unique normalized identities and enforces a passed-test floor. The total minimum is 419 tests.

Windows CI requires OpenSSL 3 before pytest; if necessary it selects a stable 3.x package rather than OpenSSL 4. Reports are read explicitly as UTF-8. The DDR HTTP/2 test waits for the client to close after responding. The new minimum is 414 tests.

In 32.0.4 browser waits use locator assertions without string eval; the application CSP is unchanged. The disposable Docker suite disables the pytest cache, not JUnit or the strict gate. The 32.0.3 Docker run reported 410 passed, one CSP-related test failure and zero skips; the new minimum is 413 tests.

The corrected 32.0.4 build installs `libatomic1` in the test and runner images before Playwright starts. If `libatomic.so.1` is missing, update the source files and rerun the Docker suite; no host installation is required. Python dependencies are cached separately, and `python -m playwright --version` checks the bundled driver before Chromium installation. This is a driver preflight, not a browser test result.

Run `uv lock` first and commit the resulting lock. On Windows run `./test.ps1 -Quick`, `-Full`, `-Docker` or `-Clean`; on Unix run `bash test.sh quick`, `full`, `docker` or `clean`. Quick permits skips and is not a release gate. Full uses `.venv-test`, project-local Chromium, and requires native OpenSSL 3 (PATH or `.tools/openssl/bin`), plus platform tools/browser libraries. On Windows prefer the Docker Linux suite and hosted Windows CI rather than global installations. Clean removes only the dedicated test environment/browser cache; reports and live settings are preserved.

Docker copies the explicit `test-source-files.txt` manifest and current lock into a temporary source directory (update the manifest when adding source files). It does not copy live config, secrets or database. Build fetches dependencies. The test container is unprivileged, network-isolated at runtime with loopback, no host mounts, CPU/memory/PID limits; it is removed after the run and the image remains cached. JUnit reports are saved under `.test-results/`. This is not a security sandbox for arbitrary trusted local Python code.

Hosted Actions run Linux, Windows, macOS on Python 3.10 and 3.13; require current lock, all extras, Chromium, and OpenSSL. Linux requires zero skips; Windows permits only six named POSIX/Linux cases and macOS three Linux cases. Portable builds are triggered after the hosted matrix succeeds on main and are artifacts, not releases. No tag until the checks and real Windows terminal smoke test pass. OS packages and image tags are not fully digest pinned.

**Never register a persistent self-hosted runner on a public repository.** Stop and remove that registration first; workflow conditions are not a trust boundary. Keep ZEON unchanged. Use a trusted private repository and a fresh registration/volume; label `dns-checker`, repository Actions variable `ENABLE_PRIVATE_RUNNER=1`. `Dockerfile.runner` extends the existing Ubuntu 24.04 runner image with uv, BusyBox and browser runtime libraries outside `/home/runner`. Build using the actual base image digest, then use `compose.runner.override.yaml` with the existing Compose file and a separate project name/volume. Do not mount the Docker socket or use privileged mode. The private workflow runs directly inside the runner container as a supplemental strict Linux check; the hosted matrix remains required. See [Russian setup](../ru/testing.md) for detailed commands. Actual container builds and hosted runs must be validated before claiming release readiness.
