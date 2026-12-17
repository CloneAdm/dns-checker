from contextlib import nullcontext
import threading
import pytest
import pinned_probe as p
from cancellation import scope, Cancelled

CFG={'NetworkTimeout':1}


def fail(*args,**kwargs):
    pytest.fail('Unexpected network operation')


@pytest.mark.parametrize('host,port',[('example.test\r\nX: bad',443),('a/b',443),('u@a',443),('a:443',443),('a',0),('a',True),('a',65536)])
def test_pinned_invalid_authority_before_socket(monkeypatch,host,port):
    monkeypatch.setattr(p.socket,'create_connection',fail)
    assert p.check(CFG,'192.0.2.1',host,port,fail)['Status']=='ERROR'


def test_pinned_authority_canonical():
    assert p.authority('пример.рф',8443)==('xn--e1afmkfd.xn--p1ai','xn--e1afmkfd.xn--p1ai:8443')
    assert p.authority('2001:db8::1',443)==('2001:db8::1','[2001:db8::1]')


def test_pinned_source_unavailable(monkeypatch):
    monkeypatch.setattr(p.socket,'create_connection',fail)
    assert p.check({**CFG,'Interface':'VPN'},'192.0.2.1','example.test',443,lambda *_:None)['Status']=='ERROR'


def test_pinned_cancel_before_head(monkeypatch):
    stop=threading.Event()
    class Context:
        def wrap_socket(self,*a,**kw):
            stop.set()
            return nullcontext(object())
    monkeypatch.setattr(p.ssl,'create_default_context',lambda **kw:Context())
    monkeypatch.setattr(p.socket,'create_connection',lambda *a,**kw:nullcontext(object()))
    with scope(stop),pytest.raises(Cancelled):
        p.check(CFG,'192.0.2.1','example.test',443,fail)


def test_pinned_same_host_sni_and_head(monkeypatch):
    seen=[]
    class TLS:
        def getpeercert(self):return {'notAfter':'date'}
        def version(self):return 'TLSv1.3'
        def sendall(self,data):seen.append(data)
    class Context:
        def wrap_socket(self,sock,server_hostname):
            seen.append(server_hostname)
            return nullcontext(TLS())
    def connect(address,**kwargs):
        seen.append((address,kwargs['source_address']))
        return nullcontext(object())
    class Response:
        status=200
        def begin(self):pass
    monkeypatch.setattr(p.ssl,'create_default_context',lambda **kw:Context())
    monkeypatch.setattr(p.socket,'create_connection',connect)
    monkeypatch.setattr(p.http.client,'HTTPResponse',lambda *a,**kw:nullcontext(Response()))
    result=p.check({**CFG,'Interface':'VPN'},'192.0.2.1','пример.рф',8443,lambda *_:'192.0.2.2')
    assert result['Status']=='OK' and result['HTTPStatus']==200
    assert seen[0]==(('192.0.2.1',8443),('192.0.2.2',0))
    assert seen[1]=='xn--e1afmkfd.xn--p1ai'
    assert b'\r\nHost: xn--e1afmkfd.xn--p1ai:8443\r\n' in seen[2]
