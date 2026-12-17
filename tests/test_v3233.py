import subprocess
import threading
import pytest
from cancellation import scope, Cancelled
from route_probe import check
from route_history import hops

CFG={'RouteHops':20,'NetworkTimeout':5,'RouteBudget':45,'RouteCycles':3,'RouteMode':'MTR'}


def fail(*args,**kwargs):
    pytest.fail('Unexpected system command')


def invoke(cfg=CFG, address='192.0.2.1', source=fail, which=lambda name:'/fixture/'+name, run=fail, os_name='posix', platform='linux'):
    return check(cfg,address,source,which,run,os_name,platform,hops)


@pytest.mark.parametrize('key,value',[('RouteHops',0),('RouteHops',65),('NetworkTimeout',True),('RouteBudget',181),('RouteCycles',0),('RouteMode','unknown')])
def test_route_invalid_config_no_command(key,value):
    assert invoke({**CFG,key:value},which=fail)['Status']=='ERROR'


def test_route_rejects_unavailable_source():
    for source in (None,'0.0.0.0','::1'):
        assert invoke({**CFG,'Interface':'VPN'},source=lambda *_:source,which=fail)['Status']=='ERROR'


def test_route_pinned_executable_and_source():
    def run(args,**kwargs):
        assert args[0]=='/fixture/mtr' and args[-1]=='192.0.2.1'
        assert args[args.index('--address')+1]=='192.0.2.2'
        assert kwargs['timeout']==45 and kwargs['env']['LC_ALL']=='C'
        return subprocess.CompletedProcess(args,0,'{"report":{"hubs":[{"count":1,"host":"192.0.2.1"}]}}','')
    result=invoke({**CFG,'Interface':'VPN'},source=lambda *_:'192.0.2.2',run=run)
    assert result['Status']=='OK' and result['Tool']=='mtr'


def test_route_windows_ipv4_binding_remains_unsupported():
    result=invoke({**CFG,'Interface':'VPN','RouteMode':'Traceroute'},source=lambda *_:'192.0.2.2',os_name='nt',platform='win32')
    assert result['Status']=='UNSUPPORTED'


def test_route_cancel_before_launch():
    stop=threading.Event()
    def which(name):
        stop.set();return '/fixture/'+name
    with scope(stop),pytest.raises(Cancelled):
        invoke(which=which)


def test_route_cancel_after_process():
    stop=threading.Event()
    def run(args,**kwargs):
        stop.set();return subprocess.CompletedProcess(args,0,'{}','')
    with scope(stop),pytest.raises(Cancelled):
        invoke(run=run)
