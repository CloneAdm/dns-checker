# macOS

Open Terminal/iTerm2 in the extracted project folder. System curl and ping are usually installed.

```bash
bash ./check-dns.sh
./check-dns.sh --domain example.com --full --no-ping
```

uv prepares the environment on Astral-supported Intel or Apple Silicon platforms. DNS/TCP and TUI use the common Python engine. ICMP uses BSD ping and ping6; use `--no-ping` if necessary. macOS CI is provided; physical Mac testing has not been performed.

## Version 6.0

[Network diagnostics, history and agents](monitoring.md). Install native route tools when needed (tracert on Windows, traceroute/MTR on Unix). prompt_toolkit is the default UI; experimental Textual is selected by `--tui --textual`. Additional checks are opt-in.
