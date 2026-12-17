"""Bound notification responses without exposing destination URLs."""
import time
import httpx
from strict_json import loads


class RateLimited(Exception):
    def __init__(self, delay=0):
        super().__init__('Telegram rate limit')
        self.delay = delay


def webhook_post(client, url, body, headers):
    # Only the status is relevant; do not buffer or decompress any body.
    with client.stream('POST', url, content=body, headers={**headers, 'Accept-Encoding': 'identity'}) as response:
        response.raise_for_status()


def read_json(response, deadline, limit=65536):
    if response.headers.get('content-encoding', 'identity').lower() != 'identity':
        raise ValueError('Unexpected notification response encoding')
    raw = bytearray()
    for chunk in response.iter_bytes():
        if len(raw) + len(chunk) > limit or time.monotonic() >= deadline:
            raise ValueError('Notification response exceeds budget')
        raw.extend(chunk)
    if time.monotonic() >= deadline:
        raise ValueError('Notification response exceeds budget')
    result = loads(raw.decode('utf-8'))
    if not isinstance(result, dict):
        raise ValueError('Invalid notification response')
    return result


def telegram_post(client, url, payload, timeout):
    deadline = time.monotonic() + min(90, max(1, timeout * 3))
    with client.stream('POST', url, json=payload, headers={'Accept-Encoding': 'identity'}) as response:
        if response.status_code == 429:
            delay = 0
            try:
                value = read_json(response, deadline).get('parameters', {}).get('retry_after')
                if type(value) is int and value > 0:
                    delay = min(86400, value)
            except (ValueError, AttributeError, httpx.HTTPError):
                pass
            raise RateLimited(delay)
        response.raise_for_status()
        if read_json(response, deadline).get('ok') is not True:
            raise ValueError('Telegram did not confirm notification')
