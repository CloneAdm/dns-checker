import errno
import socket
import pytest
from loopback_pair import paired_listeners
from ci_skip_policy import RELEASE_REQUIRED_IDENTITIES


@pytest.mark.parametrize('code',[errno.EACCES,errno.EADDRINUSE,10013,10048])
def test_loopback_pair_exhaustion_fails_and_closes(monkeypatch,code):
    real=socket.socket
    opened=[]
    class Blocked:
        def __init__(self,s): self.s=s
        def __enter__(self): return self
        def __exit__(self,*args): self.s.close()
        def bind(self,address): raise OSError(code,'blocked')
    def factory(family,kind):
        s=real(family,kind)
        opened.append(s)
        return Blocked(s) if kind==socket.SOCK_DGRAM else s
    monkeypatch.setattr(socket,'socket',factory)
    with pytest.raises(RuntimeError,match='reserve paired'):
        with paired_listeners(2): pytest.fail('unexpected bind')
    assert len(opened)==4 and all(s.fileno()==-1 for s in opened)


def test_dns_fallback_is_a_required_exact_case():
    assert ('test_v4.AdvancedTests','test_udp_truncation_tcp_fallback_real') in RELEASE_REQUIRED_IDENTITIES
    assert ('test_v3249','test_paired_listeners_real_loopback') in RELEASE_REQUIRED_IDENTITIES
