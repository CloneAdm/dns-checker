import json
import subprocess
import pytest
from route_history import hops
from route_probe import check

CFG={'RouteHops':20,'NetworkTimeout':5,'RouteBudget':45,'RouteCycles':3,'RouteMode':'Traceroute'}


@pytest.mark.parametrize('host',[None,'not-an-ip',42])
def test_mtr_malformed_host_is_not_an_observation(host):
    output=json.dumps({'report':{'hubs':[{'count':1,'host':host}]}})
    assert hops({'Tool':'mtr','Output':output})==[]


def test_mtr_unknown_host_is_an_observation():
    output=json.dumps({'report':{'hubs':[{'count':1,'host':'???','Loss%':100}]}})
    assert hops({'Tool':'mtr','Output':output})[0]['Loss_pct']==100


@pytest.mark.parametrize('raw',['','1 diagnostic message','1 not*an*answer'])
def test_traceroute_without_observations_is_partial(raw):
    result=check(CFG,'192.0.2.2',None,lambda name:name,
                 lambda args,**kw:subprocess.CompletedProcess(args,0,raw,''),'posix','linux',hops)
    assert result['Status']=='PARTIAL' and result['Hops']==[]


def test_traceroute_timeout_row_is_an_observation():
    assert hops({'Tool':'tracert','Output':'1 * * * Request timed out.'})[0]['Hop']==1
