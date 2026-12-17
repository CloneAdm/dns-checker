"""Read small, uncompressed HTTP responses completely within a budget."""
import time
from cancellation import checkpoint


def check_budget(deadline):
    checkpoint()
    if time.monotonic() >= deadline:
        raise ValueError('Response exceeds time budget')


def read_body(response, deadline, limit):
    check_budget(deadline)
    if response.headers.get('content-encoding', 'identity').strip().lower() != 'identity':
        raise ValueError('Unexpected response encoding')
    size = response.headers.get('content-length')
    if size is not None:
        if 'transfer-encoding' in response.headers:
            raise ValueError('Conflicting response framing')
        if not size.isascii() or not size.isdecimal() or len(size) > 12 or int(size) > limit:
            raise ValueError('Response exceeds size budget')
        size = int(size)
    raw = bytearray()
    chunks = iter(response.iter_bytes())
    while True:
        check_budget(deadline)
        try:
            chunk = next(chunks)
        except StopIteration:
            break
        check_budget(deadline)
        if len(raw) + len(chunk) > limit:
            raise ValueError('Response exceeds size budget')
        if size is not None and len(raw) + len(chunk) > size:
            raise ValueError('Response exceeds declared length')
        raw.extend(chunk)
    check_budget(deadline)
    if size is not None and size != len(raw):
        raise ValueError('Incomplete response')
    return bytes(raw)
