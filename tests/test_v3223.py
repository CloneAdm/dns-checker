import time
from types import SimpleNamespace
import httpx
import pytest
import bounded_http
from bounded_http import read_body


class Body(httpx.SyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.reads = 0
        self.closed = False
    def __iter__(self):
        for chunk in self.chunks:
            self.reads += 1
            yield chunk
    def close(self):
        self.closed = True


def test_http_budget_expired_before_body():
    body = Body([b'not read'])
    with httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(200, stream=body))) as client:
        with client.stream('GET', 'https://example.test') as response:
            with pytest.raises(ValueError, match='time budget'):
                read_body(response, time.monotonic()-1, 256)
    assert body.closed and body.reads == 0


def test_http_budget_expires_before_next_chunk(monkeypatch):
    body = Body([b'a', b'b'])
    ticks = iter([0, 0, 0, 2])
    monkeypatch.setattr(bounded_http, 'time', SimpleNamespace(monotonic=lambda:next(ticks)))
    with httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(200, stream=body))) as client:
        with client.stream('GET', 'https://example.test') as response:
            with pytest.raises(ValueError, match='time budget'):
                read_body(response, 1, 256)
    assert body.closed and body.reads == 1


def test_http_budget_declared_length_overrun():
    body = Body([b'ab', b'not read'])
    with httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(200, headers={'content-length':'1'}, stream=body))) as client:
        with client.stream('GET', 'https://example.test') as response:
            with pytest.raises(ValueError, match='declared length'):
                read_body(response, time.monotonic()+5, 256)
    assert body.closed and body.reads == 1


def test_http_budget_conflicting_framing():
    body = Body([b'a'])
    headers = {'content-length':'1','transfer-encoding':'chunked'}
    with httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(200, headers=headers, stream=body))) as client:
        with client.stream('GET', 'https://example.test') as response:
            with pytest.raises(ValueError, match='framing'):
                read_body(response, time.monotonic()+5, 256)
    assert body.closed and body.reads == 0


def test_http_budget_valid_chunked():
    body = Body([b'a',b'b'])
    with httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(200, headers={'transfer-encoding':'chunked'}, stream=body))) as client:
        with client.stream('GET', 'https://example.test') as response:
            assert read_body(response, time.monotonic()+5, 2) == b'ab'
    assert body.closed and body.reads == 2
