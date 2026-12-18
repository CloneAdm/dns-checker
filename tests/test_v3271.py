import os
import subprocess
import sys
import pytest
import route_process


def test_capture_does_not_poll_leader_while_readers_active(monkeypatch):
    events=[]
    class Pipe:
        def close(self):pass
    class Process:
        stdout=Pipe();stderr=Pipe();returncode=-9
        def poll(self):
            events.append('poll')
            return self.returncode
        def wait(self,timeout):
            events.append('wait')
    class Reader:
        def __init__(self,**kwargs):pass
        def start(self):pass
        def is_alive(self):return True
        def join(self,timeout):pass
    monkeypatch.setattr(route_process.subprocess,'Popen',lambda *a,**kw:Process())
    monkeypatch.setattr(route_process.threading,'Thread',Reader)
    monkeypatch.setattr(route_process,'_stop_process',lambda *a:events.append('stop'))
    with pytest.raises(subprocess.TimeoutExpired):
        route_process.run(['unused'],capture_output=True,text=True,errors='replace',timeout=0.02,env={})
    assert events==['stop','wait']


def test_capture_group_stop_precedes_leader_poll(monkeypatch):
    events=[]
    class Process:
        pid=42
        def poll(self):
            events.append('poll')
            return -9
    monkeypatch.setattr(route_process.os,'killpg',lambda pid,sig:events.append(('group',pid)),raising=False)
    monkeypatch.setattr(route_process.signal,'SIGKILL',9,raising=False)
    route_process._stop_process(Process(),True)
    assert events==[('group',42),'poll']


def test_capture_normal_exit_with_closed_pipes(monkeypatch):
    monkeypatch.setattr(route_process,'_stop_process',lambda *a:pytest.fail('normal exit must not kill group'))
    result=route_process.run([sys.executable,'-c',"import sys;sys.stdout.close();sys.stderr.close()"],capture_output=True,text=True,errors='replace',timeout=5,env=os.environ.copy())
    assert result.returncode==0
