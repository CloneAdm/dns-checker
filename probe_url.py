"""Validate diagnostic URLs and use the HTTP transport's canonical host for TLS."""
from urllib.parse import urlsplit
import httpx


def parse(url, *, https_only=False):
    if not isinstance(url, str) or not url or len(url) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError('Invalid diagnostic URL')
    try:
        parts = urlsplit(url)
        if (parts.scheme not in ('http', 'https') or not parts.hostname
                or parts.username is not None or parts.password is not None
                or any(c.isspace() or c in '\\%' for c in parts.netloc)
                or parts.netloc.endswith(':')
                or parts.port is not None and not 1 <= parts.port <= 65535
                or https_only and parts.scheme != 'https'):
            raise ValueError('Invalid diagnostic URL')
        canonical = httpx.URL(url)
        if canonical.scheme != parts.scheme or not canonical.raw_host or canonical.userinfo:
            raise ValueError('Invalid diagnostic URL')
        return canonical
    except (ValueError, httpx.InvalidURL, UnicodeError) as exc:
        raise ValueError('Invalid diagnostic HTTP(S) URL without credentials') from None
