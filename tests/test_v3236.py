import subprocess
import pytest
from route_history import hops, ROUTE_OUTPUT_LIMIT
from route_probe import check

CFG={'RouteHops':20,'NetworkTimeout':5,'RouteBudget':45,'RouteCycles':3,'RouteMode':'Traceroute'}


def probe(raw,stderr='',code=0,os_name='posix'):
    return check(CFG,'192.0.2.2',None,lambda name:name,lambda args,**kw:subprocess.CompletedProcess(args,code,raw,stderr),os_name,'win32' if os_name=='nt' else 'linux',hops)


@pytest.mark.parametrize('os_name',['posix','nt'])
def test_traceroute_does_not_parse_stderr_as_hops(os_name):
    result=probe('1 192.0.2.1 2 ms','2 198.51.100.1 1 ms',os_name=os_name)
    assert result['Status']=='OK' and len(result['Hops'])==1
    assert result['Hops'][0]['IPs']==['192.0.2.1'] and '198.51.100.1' in result['Output']


def test_traceroute_early_hop_survives_display_truncation():
    result=probe('1 192.0.2.1 2 ms\n'+'x'*25000)
    assert len(result['Output'])==20000 and result['Hops'][0]['Hop']==1


def test_traceroute_oversized_stdout_is_partial_not_tail_parsed():
    result=probe('x'*ROUTE_OUTPUT_LIMIT+'\n1 192.0.2.1 2 ms')
    assert result['Status']=='PARTIAL' and result['StructuredOutput'] is None and result['Hops']==[]


def test_traceroute_legacy_and_explicit_invalid_structured():
    route={'Tool':'traceroute','Output':'1 192.0.2.1 2 ms'}
    assert hops(route)[0]['Hop']==1
    assert hops({**route,'StructuredOutput':None})==[]


def test_traceroute_oversized_nonzero_exit_remains_error():
    result=probe('x'*(ROUTE_OUTPUT_LIMIT+1),code=1)
    assert result['Status']=='ERROR' and result['Hops']==[]
