import os
import subprocess
import sys
import pytest
import route_process


@pytest.mark.parametrize('updates',[{'encoding':'unknown-xyz'},{'encoding':'base64_codec'},{'errors':'unknown-xyz'},{'encoding':1},{'errors':None},{'capture_output':1},{'text':'yes'}])
def test_route_process_invalid_capture_options_do_not_spawn(monkeypatch,updates):
    def unexpected(*args,**kwargs):
        pytest.fail('Invalid options must not launch process')
    monkeypatch.setattr(route_process.subprocess,'Popen',unexpected)
    kw=dict(capture_output=True,text=True,errors='replace',timeout=5,env={})
    kw.update(updates)
    with pytest.raises(ValueError):
        route_process.run(['unused'],**kw)


def test_route_process_reader_construction_failure_cleans_child(monkeypatch):
    real=subprocess.Popen
    children=[]
    def spawn(*args,**kwargs):
        p=real(*args,**kwargs)
        children.append(p)
        return p
    def broken(*args,**kwargs):
        raise RuntimeError('reader construction failed')
    monkeypatch.setattr(route_process.subprocess,'Popen',spawn)
    monkeypatch.setattr(route_process.threading,'Thread',broken)
    with pytest.raises(RuntimeError,match='reader construction'):
        route_process.run([sys.executable,'-c','import time; time.sleep(20)'],capture_output=True,text=True,errors='replace',timeout=5,env=os.environ.copy())
    assert len(children)==1 and children[0].returncode is not None
    assert children[0].stdout.closed and children[0].stderr.closed
