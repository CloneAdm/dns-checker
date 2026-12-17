import subprocess
import pytest
from route_history import hops
from route_probe import check

CFG={'RouteHops':20,'NetworkTimeout':5,'RouteBudget':45,'RouteCycles':3,'RouteMode':'MTR'}


def probe(raw, code=0):
    return check(CFG,'192.0.2.2',None,lambda _: 'mtr',lambda args,**kw:subprocess.CompletedProcess(args,code,raw,'warning'),'posix','linux',hops)


@pytest.mark.parametrize('raw',['','{}','{"report":{"hubs":[]}}','{"report":{"hubs":[{"count":0}]}}','{"report":{"hubs":[' ])
def test_mtr_success_without_parseable_hops_is_partial(raw):
    result=probe(raw)
    assert result['Status']=='PARTIAL' and result['ExitCode']==0
    assert result['Hops']==[] and result['StructuredOutput']==raw


def test_mtr_nonzero_exit_is_not_partial():
    assert probe('{}',1)['Status']=='ERROR'


def test_mtr_unanswered_hop_still_is_valid_measurement():
    result=probe('{"report":{"hubs":[{"count":1,"host":"???","Loss%":100}]}}')
    assert result['Status']=='OK' and result['Hops'][0]['Loss_pct']==100


def test_route_rejects_scoped_source_before_command():
    def fail(*args,**kwargs):
        pytest.fail('Unexpected system command')
    result=check({**CFG,'Interface':'eth0'},'2001:db8::1',lambda *_:'fe80::1%eth0',fail,fail,'posix','linux',hops)
    assert result['Status']=='ERROR'
