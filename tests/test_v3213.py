import threading
from contextlib import nullcontext
import httpx
import pytest
import web_probe
from cancellation import scope, Cancelled


CFG = {'Interface':'vpn','InterfaceFamily':4,'NetworkTimeout':1,'TLSWarnDays':30}


def no_network(*args, **kwargs):
    pytest.fail('Unexpected network request')


def test_web_probe_no_fallback_on_missing_interface(monkeypatch):
    monkeypatch.setattr(web_probe.socket, 'create_connection', no_network)
    def missing(*args):
        raise ValueError('VPN missing')
    result = web_probe.check(CFG, 'https://example.test', no_network, missing)
    assert result['Status'] == result['TLS']['Status'] == 'ERROR'
    assert 'not attempted' in result['TLS']['Error']
    assert 'HTTPStatus' not in result
    assert web_probe.check(CFG, 'http://example.test', no_network, lambda *_:None)['Status'] == 'ERROR'


def test_web_probe_source_binding_both_transports(monkeypatch):
    seen = []
    class TLS:
        def getpeercert(self):
            return {'notAfter':'Dec 31 23:59:59 2035 GMT'}
        def version(self):
            return 'TLSv1.3'
    class Context:
        def wrap_socket(self, sock, server_hostname):
            assert server_hostname == 'example.test'
            return nullcontext(TLS())
    def connect(address, *, timeout, source_address):
        seen.append(source_address)
        return nullcontext(object())
    monkeypatch.setattr(web_probe.ssl, 'create_default_context', lambda **_:Context())
    monkeypatch.setattr(web_probe.socket, 'create_connection', connect)
    def client(timeout, source, ca):
        seen.append(source)
        return httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(200)))
    result = web_probe.check(CFG, 'https://example.test', client, lambda *_:'192.0.2.7')
    assert result['Status'] == 'OK' and result['TLS']['Version'] == 'TLSv1.3'
    assert seen == ['192.0.2.7', ('192.0.2.7', 0)]


def test_web_probe_cancel_between_http_and_tls(monkeypatch):
    stop = threading.Event()
    monkeypatch.setattr(web_probe.socket, 'create_connection', no_network)
    def handler(request):
        stop.set()
        return httpx.Response(200)
    with scope(stop), pytest.raises(Cancelled):
        web_probe.check(CFG, 'https://example.test', lambda *_:httpx.Client(transport=httpx.MockTransport(handler)), lambda *_:'192.0.2.7')


def test_web_probe_pre_cancelled():
    stop = threading.Event()
    stop.set()
    with scope(stop), pytest.raises(Cancelled):
        web_probe.check(CFG, 'https://example.test', no_network, no_network)
