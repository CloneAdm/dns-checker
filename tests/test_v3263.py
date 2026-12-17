import subprocess
import pytest
from route_probe import check
from route_history import hops
from route_view import page,graph

CFG={'RouteHops':20,'NetworkTimeout':5,'RouteBudget':45,'RouteCycles':3,'RouteMode':'Traceroute'}


def no_run(*args,**kwargs):
    pytest.fail('Unexpected command')


@pytest.mark.parametrize('mode,platform,address,expected',[('MTR','linux','192.0.2.1','mtr'),('Traceroute','linux','192.0.2.1','traceroute'),('Traceroute','darwin','2001:db8::1','traceroute6')])
def test_unavailable_route_retains_tool(mode,platform,address,expected):
    result=check({**CFG,'RouteMode':mode},address,None,lambda _:None,no_run,'posix',platform,hops)
    assert result['Status']=='UNAVAILABLE' and result['Tool']==expected


def test_unsupported_windows_route_retains_tool():
    result=check({**CFG,'Interface':'LAN'},'192.0.2.1',lambda *_:'192.0.2.2',lambda n:n,no_run,'nt','win32',hops)
    assert result['Status']=='UNSUPPORTED' and result['Tool']=='tracert'


def test_failed_route_command_retains_tool():
    def timeout(*args,**kwargs):
        raise subprocess.TimeoutExpired(args[0],1)
    result=check(CFG,'192.0.2.1',None,lambda n:n,timeout,'posix','linux',hops)
    assert result['Status']=='ERROR' and result['Tool']=='traceroute'


@pytest.mark.parametrize('status',['ERROR','UNAVAILABLE','UNSUPPORTED'])
def test_legacy_route_failure_without_tool_is_visible(status):
    report={'Network':{'Routes':[{'IP':'192.0.2.1','Status':status,'Error':'<script>'}]}}
    assert graph(report)[0]['Hops']==[]
    html=page(report)
    assert 'Инструмент не указан' in html and '<script>' not in html


def test_missing_tool_success_is_not_an_observation():
    assert graph({'Network':{'Routes':[{'IP':'192.0.2.1','Status':'OK'}]}})==[]
