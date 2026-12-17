import os
import subprocess
import sys
import pytest
from route_process import run, _stop_process
from route_history import ROUTE_OUTPUT_LIMIT


def child(code,timeout=5):
    return run([sys.executable,'-c',code],capture_output=True,text=True,errors='replace',timeout=timeout,env=os.environ.copy())


def test_route_process_overflow_with_inherited_pipes():
    # On POSIX the descendant inherits both pipes and must not keep readers alive.
    prefix = ("import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)']); "
              if os.name=='posix' else 'import sys; ')
    result=child(prefix+f"sys.stdout.buffer.write(b'x'*{ROUTE_OUTPUT_LIMIT+8192});sys.stdout.flush()")
    assert result.output_limited and len(result.stdout)==ROUTE_OUTPUT_LIMIT


def test_route_process_normal_exit_does_not_terminate_group(monkeypatch):
    import route_process
    def unexpected(*args):
        pytest.fail('Normal completion must not terminate group')
    monkeypatch.setattr(route_process,'_stop_process',unexpected)
    result=child("print('done')")
    assert result.returncode==0 and result.stdout=='done\n'


def test_route_process_direct_cleanup_handles_exit_race():
    class Exited:
        def poll(self): return None
        def kill(self): raise ProcessLookupError()
    _stop_process(Exited(),False)
