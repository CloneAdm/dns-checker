"""Read small, uncompressed HTTP responses completely within a budget."""
import time
from cancellation import checkpoint


def read_body(response, deadline, limit):
    checkpoint()
    if response.headers.get('content-encoding', 'identity').strip().lower() != 'identity':
        raise ValueError('Unexpected response encoding')
    size = response.headers.get('content-length')
    if size is not None:
        if not size.isascii() or not size.isdecimal() or len(size) > 12 or int(size) > limit:
            raise ValueError('Response exceeds size budget')
    raw = bytearray()
    for chunk in response.iter_bytes():
        checkpoint()
        if time.monotonic() >= deadline or len(raw) + len(chunk) > limit:
            raise ValueError('Response exceeds budget')
        raw.extend(chunk)
    checkpoint()
    if time.monotonic() >= deadline:
        raise ValueError('Response exceeds time budget')
    if size is not None and int(size) != len(raw):
        raise ValueError('Incomplete response')
    return bytes(raw)
