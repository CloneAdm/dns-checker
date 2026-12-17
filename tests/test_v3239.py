import os
import subprocess
import sys
import pytest
from route_process import run


@pytest.mark.parametrize('timeout',[0,-1,True,float('nan'),float('inf'),181,'2'])
def test_route_process_invalid_timeout_never_spawns(monkeypatch,timeout):
    def unexpected(*args,**kwargs):
        pytest.fail('Process started with an invalid timeout')
    monkeypatch.setattr(subprocess,'Popen',unexpected)
    with pytest.raises(ValueError,match='timeout'):
        run(['unused'],capture_output=True,text=True,errors='replace',timeout=timeout,env={})


def test_route_process_stdin_is_eof():
    p=run([sys.executable,'-c',"import sys; print(repr(sys.stdin.read()))"],
          capture_output=True,text=True,errors='replace',timeout=5,env=os.environ.copy())
    assert p.returncode==0 and p.stdout.strip()=="''"


def test_route_process_validates_capture_mode(monkeypatch):
    def unexpected(*args,**kwargs):
        pytest.fail('Process started without required capture mode')
    monkeypatch.setattr(subprocess,'Popen',unexpected)
    with pytest.raises(ValueError,match='capture'):
        run(['unused'],capture_output=False,text=True,errors='replace',timeout=5,env={})
