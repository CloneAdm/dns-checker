import errno
import socket
import pytest
from loopback_pair import paired_listeners


def test_paired_listeners_real_loopback():
    with paired_listeners() as (tcp,udp,port):
        assert tcp.getsockname()==udp.getsockname()==('127.0.0.1',port)
        tcp.settimeout(3); udp.settimeout(3)
        with socket.create_connection(('127.0.0.1',port),timeout=3) as client:
            conn,_=tcp.accept()
            with conn:
                conn.settimeout(3)
                client.sendall(b'T')
                assert conn.recv(1)==b'T'
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.sendto(b'U',('127.0.0.1',port))
            data,peer=udp.recvfrom(16)
            assert data==b'U'
            udp.sendto(b'R',peer)
            assert client.recvfrom(16)[0]==b'R'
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
