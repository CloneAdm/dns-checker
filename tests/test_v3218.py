import threading
import httpx
import pytest
from cancellation import Cancelled, scope
from collector_http import post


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


def send(handler, require_ack=True):
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        return post(client, 'https://collector.test/', 'fixture', {'id':'example'}, 1, require_ack)


def test_collector_http_ack_and_headers():
    body = Body([b'{"id":"example",', b'"status":"stored"}'])
    def handler(request):
        assert request.url.path == '/api/v1/ingest'
        assert request.headers['authorization'] == 'Bearer fixture'
        assert request.headers['accept-encoding'] == 'identity'
        return httpx.Response(200, stream=body)
    send(handler)
    assert body.closed and body.reads == 2


@pytest.mark.parametrize('headers,reads', [({'content-length':'16385'},0), ({'content-length':'100'},1), ({'content-encoding':'gzip'},0)])
def test_collector_http_rejects_invalid_length_or_encoding(headers, reads):
    body = Body([b'{"id":"example","status":"stored"}'])
    with pytest.raises(ValueError):
        send(lambda _:httpx.Response(200, headers=headers, stream=body))
    assert body.closed and body.reads == reads


def test_collector_http_rejects_bad_ack():
    for code, raw in ((202,b'{"id":"example","status":"stored"}'), (200,b'{"id":"wrong","status":"stored"}'), (200,b'{"id":"wrong","id":"example","status":"stored"}'), (200,b'[]')):
        with pytest.raises(ValueError):
            send(lambda _:httpx.Response(code, content=raw))


def test_collector_http_no_ack_does_not_buffer():
    body = Body([b'x'*16385])
    send(lambda _:httpx.Response(204,stream=body), False)
    assert body.closed and body.reads == 0


def test_collector_http_cancellation():
    stop = threading.Event()
    stop.set()
    with scope(stop), pytest.raises(Cancelled):
        send(lambda _:pytest.fail('request after cancellation'))
    stop.clear()
    class CancelBody(Body):
        def __iter__(self):
            stop.set()
            yield b'{"id":"example","status":"stored"}'
    body = CancelBody([])
    with scope(stop), pytest.raises(Cancelled):
        send(lambda _:httpx.Response(200,stream=body))
    assert body.closed
