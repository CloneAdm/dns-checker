import os
import subprocess
import sys
import threading
import pytest
from cancellation import Cancelled, scope
from route_history import ROUTE_OUTPUT_LIMIT, hops
from route_probe import check
from route_process import run


def child(code, timeout=5):
    return run([sys.executable,'-c',code],capture_output=True,text=True,errors='replace',timeout=timeout,env=os.environ.copy())


def test_route_process_captures_both_streams():
    p=child("import sys; print('out'); print('err',file=sys.stderr)")
    assert p.returncode==0 and p.stdout=='out\n' and p.stderr=='err\n' and not p.output_limited


@pytest.mark.parametrize('stream',['stdout','stderr'])
def test_route_process_limits_output_while_running(stream):
    p=child(f"import sys,time; sys.{stream}.buffer.write(b'x'*{ROUTE_OUTPUT_LIMIT+8192}); sys.{stream}.flush(); time.sleep(30)")
    assert p.output_limited and len(getattr(p,stream))==ROUTE_OUTPUT_LIMIT


def test_route_process_timeout():
    with pytest.raises(subprocess.TimeoutExpired):
        child('import time; time.sleep(30)',timeout=0.15)


def test_route_process_cancellation():
    stop=threading.Event()
    timer=threading.Timer(0.15,stop.set)
    try:
        timer.start()
        with scope(stop),pytest.raises(Cancelled):
            child('import time; time.sleep(30)')
    finally:
        timer.cancel()
        timer.join()


def test_route_capture_overflow_is_partial_even_after_kill():
    def limited(args,**kw):
        p=subprocess.CompletedProcess(args,-9,'1 192.0.2.1 2 ms','')
        p.output_limited=True
        return p
    cfg={'RouteHops':20,'NetworkTimeout':5,'RouteBudget':45,'RouteCycles':3,'RouteMode':'Traceroute'}
    result=check(cfg,'192.0.2.2',None,lambda _: 'traceroute',limited,'posix','linux',hops)
    assert result['Status']=='PARTIAL' and result['StructuredOutput'] is None and result['Hops']==[]
