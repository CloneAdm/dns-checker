# Hosted Windows OpenSSL provisioning: bounded HTTP retry

Base: `b03fc7131e70473abac75ede42be54ae299677c2`.
GitHub Actions run 51778974636, Windows Python 3.13 job
160073676258 (2026-12-25 11:37:57 UTC): two CondaHTTPError HTTP 502
responses while retrieving conda-forge ca-certificates
2026.11.20-h4c7d964_0, then create exit 1, before transaction preparation.
Windows Python 3.10 job 160073676018 selected the same CA package and
OpenSSL 3.5.10; preparing, verifying, executing transaction and
OpenSSL 3 check passed. This demonstrates the observed HTTP failure,
not the underlying reason for the upstream gateway response.

The provisioning fallback can retry exactly once after an explicit,
complete diagnostic with retryable Conda HTTP status (408, 429, 500,
502, 503, 504), before any recorded transaction. Unknown, contradictory,
permanent, excessive-output, transaction, timeout and launch failures
do not retry. No retry after a successful create fails OpenSSL version
verification. The original total 600-second create budget includes both
attempts and 3-second backoff. Both attempts use the same fixed
conda-forge channel, strict priority, package selector and no-default-
packages policy. Each attempt allocates a fresh nonexistent environment
under a newly allocated runner TEMP directory. Failed partial prefixes
are not reused or deleted from arbitrary paths. The original installed
OpenSSL discovery and post-create version check remain unchanged.

Conda stdout/stderr are directed to a temporary file, read only up to
64 KiB after failure for classification. Logs report attempt/exit/category
and numeric HTTP codes only, not raw failing URLs, credentials or full
child output. Excessive output is fail-closed; file lifetime and child
execution are bounded by the attempt. The selected OpenSSL path is
only published after existing version verification.

Acceptance: exact source-only focused pytest (16/16), with original
conftest, Python 3.12.3/pytest 9.1.1 and cached prompt-toolkit 3.0.52.
Offline temporary environment; tests cover observed HTTP502, fresh
prefix and partial preservation, budget, once-only retry, mixed and
permanent HTTP, unknown output, transaction marker, diagnostic overflow,
timeout and post-create version refusal. Separate actual Linux child
process fixture ran a fake Conda executable with HTTP502 stderr/exit1
then success and fake OpenSSL verification; two distinct prefixes,
no network. Stable diagnostic output SHA256
`e2ed0c5da2565417c063696dc845b825042fbfab332f1e92586bf760dae31992`.
No actual hosted Windows retry or DNS/network/real Conda install;
full suite and new hosted CI NOT_RUN. Existing run not retried.
No release version change or deployment.
