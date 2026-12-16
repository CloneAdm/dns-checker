"""Регрессии 21.1–22.0."""
import pytest


def test_latest_one_snapshot(tmp_path,monkeypatch):
    from observability import Store
    from test_v6 import report
    db=Store(tmp_path/'db');db.put(report())
    monkeypatch.setattr(db,'list',lambda *a:pytest.fail('separate list'))
    monkeypatch.setattr(db,'get',lambda *a:pytest.fail('separate get'))
    assert db.latest('local','default','example.com')==report()
    assert db.latest('other','default','example.com') is None


def test_matrix_corrupt_agent(tmp_path):
    from agent_matrix import latest_matrix
    from observability import Store
    from test_v6 import report
    db=Store(tmp_path/'db');bad=db.put(report(),'bad');db.put(report(),'good')
    with db.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',('{',bad))
    result=latest_matrix(db,'example.com','default')
    assert result['InvalidAgents']==['bad'] and len(result['Agents'])==2
    assert result['Rows'][0]['Status']=='INCONCLUSIVE' and result['Rows'][0]['Comparable']==1


def test_route_nonfinite_duplicate():
    import json
    from route_history import hops
    data={'report':{'hubs':[{'count':1,'host':'192.0.2.1','Avg':10**400,'Loss%':0},{'count':2,'host':'192.0.2.2','Avg':1},{'count':2,'host':'192.0.2.3','Avg':2}]}}
    rows=hops({'Tool':'mtr','Output':json.dumps(data)})
    assert len(rows)==1 and rows[0]['RTT_ms']==[]


def test_chart_corrupt_counters():
    from web_charts import timeline
    base=dict(agent='pc',profile='default',domain='example.com',received='date')
    page=timeline([{**base,'queries':1,'successful':2},{**base,'queries':-1,'successful':0},{**base,'queries':1,'successful':1}])
    assert page.count('<circle ')==1 and '1/1' in page


def test_snapshot_ipv6_equivalence():
    from network_snapshot import compare
    def snapshot(ip):return {'Network':{'Interfaces':[{'Name':'eth0','Up':True,'Addresses':[ip]}],'DefaultRoutes':[],'SystemDNS':[ip],'Status':'OK'}}
    a,b=snapshot('2001:0db8:0:0:0:0:0:1'),snapshot('2001:db8::1')
    r=compare(a,b);assert not r['Interfaces'] and not r['DNSAdded'] and not r['DNSOrderChanged']
    b['Network']['SystemDNS']=['invalid']
    with pytest.raises(ValueError):compare(a,b)


def test_ci_suite_failure(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'junit.xml'
    for xml in ('<testsuite errors="1"><testcase name="ok"/></testsuite>','<testsuites><testsuite><error/><testcase name="ok"/></testsuite></testsuites>'):
        p.write_text(xml)
        with pytest.raises(ValueError):check(p,['ok'])


def test_incident_endpoint_change():
    from test_v6 import report
    from incidents import events
    a,b=report(),report('192.0.2.2')
    a['Queries'][0]['Endpoint']='https://one.example/dns-query';b['Queries'][0]['Endpoint']='https://two.example/dns-query'
    assert events(a,b)==[]
    b['Queries'][0]['Endpoint']=a['Queries'][0]['Endpoint'];assert events(a,b)[0][0]=='DNS_IP_CHANGED'


def test_compare_invalid_latency():
    from observability import compare_reports
    from test_v6 import report
    a,b=report(),report()
    for v in (True,-1,float('inf'),10**400):
        a['Queries'][0]['DNS_ms']=v
        assert compare_reports(a,b)['LatencyChanges']==[]
    a['Queries'][0]['DNS_ms']=5;assert compare_reports(a,b)['LatencyChanges'][0]['Delta_ms']==7


def test_router_no_implicit_proxy():
    import check_dns
    script=(check_dns.ROOT/'router-agent.sh').read_text(encoding='utf-8')
    calls=[line for line in script.splitlines() if ' | curl -q ' in line]
    assert len(calls)==2 and all("--noproxy '*'" in line for line in calls)


def test_collection_canonical_version(tmp_path):
    import json
    from release_collection import check
    p=tmp_path/'manifest.json';p.write_text(json.dumps({'base':'021.0.0','releases':[{}]}))
    with pytest.raises(ValueError,match='версия'):check(p)
