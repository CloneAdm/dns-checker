# UI003 / MAINT002 — mandatory Textual pilot parity

Baseline `1634f736d4d85a03aa2078d8d7a8d1d24d902b91`; exact locally
tested correction `ea34c7687b36b51ea87647925e1425f6ea2991ad`.
Product version 32.0.20 unchanged; no runtime, lock, CI-policy or other
test changed. Parent push CI run 51718145782 has five failures at
`tests/test_v6.py::test_textual_pilot` line 215, macOS 3.13 cancelled,
portable skipped. The obsolete expectation made Full enable Trace.
Independent before reproduction: one failure in 5.06 s, SHA-256
`9afd70caf74eb52f2912510892c5ac6399cbe2de8356baaf737c688af15ea6e2`.

Preserved mandatory test ID and title/domain/table/no-save/no-run checks.
Actual mouse click and keyboard Enter check explicit Trace=False;
keyboard also checks Trace=True, with intended inputs reset each time
to detect an inert handler. Every unrelated switch is preserved.
All transport, Authoritative, Interception and interactive ICMP are
selected; mock scan/socket/interface and temporary absent database
assert no network or storage actions. Separate existing F1/busy/denied
pilot unchanged. Both targeted pilots PASS 2/2 in 7.09 s, SHA-256
`e28ee5eeb83d3f26d8ab8b3963d497b5000e9975e098c989d139ba3faf509d20`.

Linux Python 3.13.11, cached pinned Textual 8.2.8 and Playwright 1.66.0.
53 installed package versions checked against exact uv.lock with no
mismatches (SHA-256 `9860f72b83fae766296a22465bf81e6b466d7eba24976841d3e24dd16d84039c`).
Full pytest in private user/network namespace with loopback only:
485 PASS, zero failed/skipped, 42.25 s. Existing CI skip policy and
mandatory test list PASS, JUnit count 485. No external DNS probes.
Full log SHA-256 `98c3d6e508819a41a592a86ab264955fdf170f90e4476294f0c882d6b129ed0e`;
JUnit SHA-256 `2f3c2321eb1738fc68d65b394f4a83b4e7453159a689c66e5f7f8fb4629a3fa1`;
installed-pins SHA-256 `0b895f3bce05ad87c8dc6d19afda7ae9cb570bf18e8dd7f4d8fd2f3edc5b1d9f`.

Publication is isolated source acceptance only. New branch CI is
pending/not yet verified at receipt creation; Windows/macOS local
acceptance, portable rebuild, actual network/router and deployment
NOT_RUN. No main/tag, no new release version, no test deletion.
