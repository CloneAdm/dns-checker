import httpx
import pytest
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


def test_webhook_does_not_read_body():
    body = Body([b'x'*65537])
    def handler(request):
        assert request.headers['accept-encoding'] == 'identity'
        assert request.content == b'payload'
        return httpx.Response(204, stream=body)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        webhook_post(client, 'https://example.test', b'payload', {})
    assert body.closed and body.reads == 0


def test_telegram_bounded_stream():
    body = Body([b'x'*65536, b'x', b'not read'])
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=body))) as client:
        with pytest.raises(ValueError, match='budget'):
            telegram_post(client, 'https://example.test', {}, 1)
    assert body.closed and body.reads == 2


def test_telegram_strict_acknowledgement():
    for content, valid in ((b'{"ok":true}', True), (b'{"ok":false,"ok":true}', False), (b'{"ok":1}', False), (b'[]', False)):
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, content=content))) as client:
            if valid:
                telegram_post(client, 'https://example.test', {}, 1)
            else:
                with pytest.raises(ValueError):
                    telegram_post(client, 'https://example.test', {}, 1)


def test_telegram_rate_limit_and_encoding():
    for content, delay in ((b'{"parameters":{"retry_after":123}}', 123), (b'{"parameters":{"retry_after":999999}}', 86400), (b'{"parameters":{"retry_after":true}}', 0), (b'broken', 0)):
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(429, content=content))) as client:
            with pytest.raises(RateLimited) as error:
                telegram_post(client, 'https://example.test', {}, 1)
            assert error.value.delay == delay
    body = Body([b'ignored'])
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, headers={'content-encoding':'gzip'}, stream=body))) as client:
        with pytest.raises(ValueError, match='encoding'):
            telegram_post(client, 'https://example.test', {}, 1)
    assert body.closed and body.reads == 0
