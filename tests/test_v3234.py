import json
import subprocess
from route_history import hops, compare, MTR_OUTPUT_LIMIT
from route_probe import check

CFG={'RouteHops':20,'NetworkTimeout':5,'RouteBudget':45,'RouteCycles':3,'RouteMode':'MTR'}


def output(extra=''):
    return json.dumps({'report':{'hubs':[{'count':1,'host':'192.0.2.1','Avg':2.5,'Loss%':0}], 'extra':extra}})


def probe(stdout,stderr):
    return check(CFG,'192.0.2.2',None,lambda _: 'mtr',lambda args,**kw:subprocess.CompletedProcess(args,0,stdout,stderr),'posix','linux',hops)


def test_mtr_stderr_does_not_destroy_json():
    result=probe(output(),'warning')
    assert result['Status']=='OK' and result['Output'].endswith('warning')
    assert result['Hops']==[{'Hop':1,'IPs':['192.0.2.1'],'RTT_ms':[2.5],'Loss_pct':0}]
    assert compare(result,result)['Status']=='SAME_OBSERVED'


def test_mtr_structured_output_not_truncated_to_display_budget():
    raw=output('x'*30000)
    result=probe(raw,'warning')
    assert len(result['Output'])==20000 and result['StructuredOutput']==raw
    assert result['Hops'][0]['Hop']==1


def test_mtr_oversized_output_is_partial_not_tail_parsed():
    result=probe('x'*MTR_OUTPUT_LIMIT+output(),'')
    assert result['Status']=='PARTIAL' and result['StructuredOutput'] is None
    assert result['Hops']==[]


def test_mtr_legacy_report_and_explicit_invalid_structured():
    route={'Tool':'mtr','Output':output()}
    assert hops(route)[0]['Hop']==1
    assert hops({**route,'StructuredOutput':None})==[]


def test_mtr_rejects_too_many_hubs():
    raw=json.dumps({'report':{'hubs':[{'count':1,'host':'192.0.2.1'}]*65}})
    assert hops({'Tool':'mtr','Output':raw})==[]
