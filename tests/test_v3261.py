import json
import pytest
from route_history import hops, compare


def route(**kw):
    return {'IP':'192.0.2.1','Tool':'traceroute','Output':'1 192.0.2.2 2 ms',**kw}


@pytest.mark.parametrize('status',['ERROR','UNAVAILABLE','UNSUPPORTED',None,False,{}])
def test_failed_route_is_not_comparable(status):
    assert compare(route(Status=status),route(Status='OK'))=={'Status':'INCOMPARABLE','Changes':[]}


def test_partial_route_can_compare_observed_hops():
    assert compare(route(Status='PARTIAL'),route(Status='OK'))['Status']=='SAME_OBSERVED'


@pytest.mark.parametrize('tool,raw',[('traceroute','1 192.0.2.2 2 ms'),('mtr',json.dumps({'report':{'hubs':[{'count':1,'host':'192.0.2.2'}]}}))])
def test_structured_route_does_not_depend_on_display_field(tool,raw):
    result=hops(route(Tool=tool,Output=None,StructuredOutput=raw))
    assert result[0]['IPs']==['192.0.2.2']


def test_explicit_missing_structured_output_never_falls_back():
    assert hops(route(StructuredOutput=None))==[]
