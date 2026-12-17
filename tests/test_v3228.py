from contextlib import nullcontext
import threading
import httpx
import pytest
from probe_url import parse
from cancellation import scope, Cancelled
import web_probe

CFG = {'NetworkTimeout':1, 'TLSWarnDays':30}


def no_network(*args, **kwargs):
    pytest.fail('Unexpected network operation')


@pytest.mark.parametrize('url', ['https://example.test:0','https://example.test:65536','https://example.test:', 'https://[::1', 'https://@example.test', 'https://user:secret@example.test', 'https://example.test\n/path', 'https://exa mple.test', 'https://foo\\bar', 'https://[fe80::1%25eth0]', 'ftp://example.test'])
def test_invalid_probe_url_does_not_connect(url, monkeypatch):
    monkeypatch.setattr(web_probe.socket, 'create_connection', no_network)
    result = web_probe.check(CFG, url, no_network, no_network)
    assert result['Status'] == 'ERROR' and result['URL'] == '[invalid URL]'
    assert 'secret' not in str(result)


def test_probe_url_canonical_target():
    assert parse('https://пример.рф:8443/a').raw_host == b'xn--e1afmkfd.xn--p1ai'
    assert parse('http://[::1]:8080').port == 8080
    assert parse('https://example.test:443').port is None
    with pytest.raises(ValueError):
        parse('http://example.test', https_only=True)


def test_http_tls_share_idna_target(monkeypatch):
    seen = []
    def handler(request):
        seen.append((request.url.raw_host.decode('ascii'),request.url.port))
        return httpx.Response(200)
    def connect(address, **kwargs):
        seen.append(address)
        return nullcontext(object())
    class TLS:
        def getpeercert(self):
            return {'notAfter':'Dec 31 23:59:59 2035 GMT'}
        def version(self):
            return 'TLSv1.3'
    class Context:
        def wrap_socket(self, sock, server_hostname):
            seen.append(server_hostname)
            return nullcontext(TLS())
    monkeypatch.setattr(web_probe.socket, 'create_connection', connect)
    monkeypatch.setattr(web_probe.ssl, 'create_default_context', lambda **_:Context())
    result = web_probe.check(CFG, 'https://пример.рф:8443/a', lambda *_:httpx.Client(transport=httpx.MockTransport(handler)), no_network)
    host = 'xn--e1afmkfd.xn--p1ai'
    assert result['Status'] == result['TLS']['Status'] == 'OK'
    assert seen == [(host,8443),(host,8443),host]


def test_web_probe_cancel_after_client_creation(monkeypatch):
    stop = threading.Event()
    monkeypatch.setattr(web_probe.socket, 'create_connection', no_network)
    def client(*args):
        stop.set()
        return httpx.Client(transport=httpx.MockTransport(no_network))
    with scope(stop), pytest.raises(Cancelled):
        web_probe.check(CFG, 'https://example.test', client, no_network)
