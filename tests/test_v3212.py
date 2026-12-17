import threading
import httpx
import pytest
from cancellation import scope, Cancelled
from delivery_http import RateLimited, telegram_post, webhook_post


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


def test_notification_pre_cancelled():
    stop = threading.Event()
    stop.set()
    with scope(stop), httpx.Client(transport=httpx.MockTransport(lambda _: pytest.fail('network after cancel'))) as client:
        with pytest.raises(Cancelled):
            webhook_post(client, 'https://example.test', b'body', {})
        with pytest.raises(Cancelled):
            telegram_post(client, 'https://example.test', {}, 1)


def test_notification_content_length():
    for headers, reads in (({'content-length':'65537'}, 0), ({'content-length':'20'}, 1), ({'content-length':'-1'}, 0)):
        body = Body([b'{"ok":true}'])
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, headers=headers, stream=body))) as client:
            with pytest.raises(ValueError):
                telegram_post(client, 'https://example.test', {}, 1)
        assert body.closed and body.reads == reads


def test_notification_exact_status():
    for code in (201, 202, 206):
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(code, json={'ok':True}))) as client:
            with pytest.raises(ValueError, match='HTTP 200'):
                telegram_post(client, 'https://example.test', {}, 1)


def test_notification_retry_header():
    for header, content, expected in (('60', b'broken', 60), ('60', b'{"parameters":{"retry_after":120}}', 120), ('999999', b'{}', 86400), ('-1', b'{}', 0)):
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(429, headers={'retry-after':header}, content=content))) as client:
            with pytest.raises(RateLimited) as error:
                telegram_post(client, 'https://example.test', {}, 1)
        assert error.value.delay == expected


def test_notification_cancelled_rate_limit():
    stop = threading.Event()
    def handler(request):
        stop.set()
        return httpx.Response(429, headers={'retry-after':'90'}, json={})
    with scope(stop), httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(RateLimited) as error:
            telegram_post(client, 'https://example.test', {}, 1)
    assert error.value.delay == 90
