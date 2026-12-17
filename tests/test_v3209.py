import threading
import time
import httpx
import pytest
from bounded_http import read_body
from cancellation import Cancelled, scope
from public_ip_http import fetch


class Body(httpx.SyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.closed = False
        self.reads = 0
    def __iter__(self):
        for chunk in self.chunks:
            self.reads += 1
            yield chunk
    def close(self):
        self.closed = True


def test_public_ip_full_response():
    body = Body([b'8.8.', b'8.8\n'])
    def handler(request):
        assert request.headers['accept-encoding'] == 'identity'
        return httpx.Response(200, stream=body)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert str(fetch(client, 'https://example.test', 4, 1)) == '8.8.8.8'
    assert body.closed and body.reads == 2


def test_public_ip_rejects_valid_prefix():
    body = Body([b'8.8.8.8'.ljust(256), b'x'])
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=body))) as client:
        with pytest.raises(ValueError, match='budget'):
            fetch(client, 'https://example.test', 4, 1)
    assert body.closed and body.reads == 2


def test_public_ip_invalid_status_and_address():
    for status, address, family in ((206, '8.8.8.8', 4), (200, '224.0.0.1', 4), (200, 'ff02::1', 6), (200, '2606:4700::1111%eth0', 6), (200, '8.8.8.8', 6), (200, '192.168.0.1', 4)):
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(status, text=address))) as client:
            with pytest.raises(ValueError):
                fetch(client, 'https://example.test', family, 1)


def test_bounded_http_preflight_and_incomplete():
    for headers in ({'content-length':'257'}, {'content-length':'-1'}, {'content-encoding':'gzip'}):
        body = Body([b'x'])
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, headers=headers, stream=body))) as client:
            with pytest.raises(ValueError):
                fetch(client, 'https://example.test', 4, 1)
        assert body.closed and body.reads == 0
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, headers={'content-length':'9'}, stream=Body([b'8.8.8.8'])))) as client:
        with pytest.raises(ValueError, match='Incomplete'):
            fetch(client, 'https://example.test', 4, 1)


def test_bounded_http_cancel_and_deadline():
    stop = threading.Event()
    class CancelBody(Body):
        def __iter__(self):
            stop.set()
            yield b'8.8.8.8'
    body = CancelBody([])
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=body))) as client, scope(stop):
        with pytest.raises(Cancelled):
            fetch(client, 'https://example.test', 4, 1)
    assert body.closed
    stop.clear()
    with pytest.raises(ValueError, match='time budget'):
        read_body(httpx.Response(200, content=b''), time.monotonic()-1, 256)
