import errno
import socket
import pytest
from loopback_pair import paired_listeners


def test_paired_listeners_real_loopback():
    with paired_listeners() as (tcp,udp,port):
        assert tcp.getsockname()==udp.getsockname()==('127.0.0.1',port)
        assert tcp.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)
    assert tcp.fileno()==udp.fileno()==-1


def test_paired_listeners_retries_udp_collision(monkeypatch):
    real=socket.socket
    opened=[]
    class FakeUDP:
        def __init__(self,delegate): self.delegate=delegate
        def __enter__(self): return self
        def __exit__(self,*args): self.delegate.close()
        def bind(self,address): raise OSError(errno.EACCES,'reserved UDP port')
    def factory(family,kind):
        s=real(family,kind)
        opened.append(s)
        if kind==socket.SOCK_DGRAM and len(opened)==2: return FakeUDP(s)
        return s
    monkeypatch.setattr(socket,'socket',factory)
    with paired_listeners() as (tcp,udp,port):
        assert len(opened)==4
        assert all(s.fileno()==-1 for s in opened[:2])
    assert all(s.fileno()==-1 for s in opened)


@pytest.mark.parametrize('attempts',[0,True,129])
def test_paired_listeners_validates_budget(attempts):
    with pytest.raises(ValueError):
        with paired_listeners(attempts): pass
