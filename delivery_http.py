"""Bound notification responses without exposing destination URLs."""
import time
import httpx
from strict_json import loads
from bounded_http import read_body
from cancellation import checkpoint, Cancelled


class RateLimited(Exception):
    def __init__(self, delay=0):
        super().__init__('Telegram rate limit')
        self.delay = delay


def webhook_post(client, url, body, headers):
    checkpoint()
    # Only the status is relevant; do not buffer or decompress any body.
    with client.stream('POST', url, content=body, headers={**headers, 'Accept-Encoding': 'identity'}) as response:
        response.raise_for_status()


def read_json(response, deadline, limit=65536):
    result = loads(read_body(response, deadline, limit).decode('utf-8'))
    if not isinstance(result, dict):
        raise ValueError('Invalid notification response')
    return result


def telegram_post(client, url, payload, timeout):
    checkpoint()
    deadline = time.monotonic() + min(90, max(1, timeout * 3))
    with client.stream('POST', url, json=payload, headers={'Accept-Encoding': 'identity'}) as response:
        if response.status_code == 429:
            delay = 0
            retry = response.headers.get('retry-after', '')
            if retry.isascii() and retry.isdecimal() and len(retry) <= 12:
                delay = min(86400, int(retry))
            try:
                value = read_json(response, deadline).get('parameters', {}).get('retry_after')
                if type(value) is int and value > 0:
                    delay = max(delay, min(86400, value))
            except (ValueError, AttributeError, httpx.HTTPError, Cancelled):
                # Preserve known rate limiting even if the body cannot be read.
                pass
            raise RateLimited(delay)
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError('Telegram requires HTTP 200')
        if read_json(response, deadline).get('ok') is not True:
            raise ValueError('Telegram did not confirm notification')
