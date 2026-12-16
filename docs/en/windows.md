# Windows

Extract into a writable folder, open Windows Terminal / PowerShell (UTF-8, approximately 100×28).

```powershell
cd C:\dns-checker
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-dns.ps1
```

The launcher prepares uv, Python, .venv and dependencies. The first run requires Internet; system policies remain unchanged. Respect administrator restrictions. Examples:

```powershell
.\check-dns.ps1 -Help
.\check-dns.ps1 -Domain example.com -Full -Type Both -Ports '443,80'
.\check-dns.ps1 -Watch -WatchInterval 60
```

Use arrows, Enter, Tab, mouse, F5, F2 and Esc. For PyPI access problems use a trusted uv index, never disable TLS. Set `$env:DNS_CHECKER_PYTHON='C:\path\python.exe'` for a prepared interpreter. The legacy `check-dns-native.ps1` works without Python but lacks the TUI and secure DNS transports. Store private settings in `config.local.json`; reports are in `reports/`.

## Version 6.0

[Network diagnostics, history and agents](monitoring.md). Install native route tools when needed (tracert on Windows, traceroute/MTR on Unix). prompt_toolkit is the default UI; experimental Textual is selected by `--tui --textual`. Additional checks are opt-in.

Starting with candidate 32.0.6, redirected CLI output defaults to UTF-8. Explicit `PYTHONIOENCODING` and terminal encodings are preserved; characters unsupported by a strict encoding are escaped instead of causing a crash. Read redirected data as UTF-8 or an explicitly agreed encoding. No system encoding changes are made.
