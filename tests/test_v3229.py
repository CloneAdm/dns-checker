import threading
import httpx
import pytest
from cancellation import scope, Cancelled
from public_ip_http import fetch


def no_request(*args, **kwargs):
    pytest.fail('Unexpected network request')


@pytest.mark.parametrize('url,family,timeout', [
    ('http://example.test',4,1), ('https://example.test:0',4,1),
    ('https://user:secret@example.test',4,1), ('https://example.test',True,1),
    ('https://example.test',5,1), ('https://example.test',4,0),
    ('https://example.test',4,float('nan')), ('https://example.test',4,float('inf')),
    ('https://example.test',4,True),
])
def test_public_ip_rejects_invalid_request_before_transport(url, family, timeout):
    with httpx.Client(transport=httpx.MockTransport(no_request)) as client:
        with pytest.raises(ValueError):
            fetch(client, url, family, timeout)


def test_public_ip_cancelled_before_request():
    stop = threading.Event()
    stop.set()
    with scope(stop), httpx.Client(transport=httpx.MockTransport(no_request)) as client:
        with pytest.raises(Cancelled):
            fetch(client, 'https://example.test', 4, 1)


def test_public_ip_canonical_https_request():
    def handler(request):
        assert request.url.raw_host == b'xn--e1afmkfd.xn--p1ai'
        assert request.url.port == 8443
        assert request.headers['accept-encoding'] == 'identity'
        return httpx.Response(200, content=b'8.8.8.8\n')
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert str(fetch(client, 'https://пример.рф:8443/', 4, 1)) == '8.8.8.8'


def test_public_ip_cancelled_on_response_close():
    stop = threading.Event()
    class Body(httpx.SyncByteStream):
        def __iter__(self):
            yield b'8.8.8.8'
        def close(self):
            stop.set()
    with scope(stop), httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(200, stream=Body()))) as client:
        with pytest.raises(Cancelled):
            fetch(client, 'https://example.test', 4, 1)
