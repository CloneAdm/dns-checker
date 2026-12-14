# Docker / Compose

Install Docker using the OS-specific official method. The image uses uv and an unprivileged user.

```bash
docker build -t dns-checker:6.0.0 .
docker run --rm -it dns-checker:6.0.0 --tui
docker run --rm dns-checker:6.0.0 --domain example.com --full --no-ping --no-save
docker compose up -d --build
docker compose logs -f
docker compose down
```

Compose persists reports in a named volume and disables ICMP with capabilities dropped. Configure your own target locally or pass CLI options. Container networking can differ from host networking. The image excludes private configuration. Build validation is provided in CI; Docker is unavailable in the local test environment.

## Version 6.0

[Network diagnostics, history and agents](monitoring.md). Install native route tools when needed (tracert on Windows, traceroute/MTR on Unix). prompt_toolkit is the default UI; experimental Textual is selected by `--tui --textual`. Additional checks are opt-in.
