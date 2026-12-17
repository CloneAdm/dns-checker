"""Регрессии 23.1–24.0."""
import pytest


def test_configured_agent_outside_sample(tmp_path):
    from observability import Store
    from agent_health import inventory
    from test_v6 import report
    import datetime as dt
    s=Store(tmp_path/'db');ident=s.put(report(),'wanted')
    with s.connect() as c:
        c.execute('UPDATE runs SET received=? WHERE id=?',('2025-01-01T00:00:00+00:00',ident))
        c.executemany('INSERT INTO agent_heartbeat VALUES (?,?)',[(f'a{i:03}','2026-01-01T00:00:00+00:00') for i in range(201)]+[('wanted','2025-01-01T00:00:00+00:00')])
    r=inventory(s,expected=['wanted'],now=dt.datetime(2026,1,2,tzinfo=dt.timezone.utc))
    a=next(x for x in r['Agents'] if x['Agent']=='wanted')
    assert a['HeartbeatStatus']==a['ReportStatus']=='STALE'


def test_rules_bool_port():
    from report_rules import evaluate
    from test_v6 import report
    r=report();rule=[{'name':'tcp','kind':'tcp-open','port':1}]
    r['Ports']=[{'IP':'192.0.2.1','Port':True,'Status':'OPEN'}]
    assert evaluate(r,rule)['Status']=='UNKNOWN'
    r['Ports'][0]['Port']=1
    assert evaluate(r,rule)['Status']=='PASS'


def test_rules_bad_coverage_metadata():
    from report_rules import evaluate
    from test_v6 import report
    r=report();r['UniqueIPs']=[{'IP':'192.0.2.1','Ping':'OK'}];rule=[{'name':'icmp','kind':'icmp-positive'}]
    for metadata in (None,{}, {'TotalIPs':True,'SelectedIPs':['192.0.2.1']},{'TotalIPs':0,'SelectedIPs':[]}):
        r['Network']={'ScheduledProbes':metadata}
        assert evaluate(r,rule)['Status']=='UNKNOWN'
    r['Network']['ScheduledProbes']={'TotalIPs':1,'SelectedIPs':['192.0.2.1']}
    assert evaluate(r,rule)['Status']=='PASS'


def test_task_failed_start(monkeypatch):
    from task_manager import TaskManager
    import threading
    manager=TaskManager()
    def broken(self):raise RuntimeError('thread limit')
    with monkeypatch.context() as m:
        m.setattr(threading.Thread,'start',broken)
        with pytest.raises(RuntimeError):manager.start('test',lambda:None)
    assert manager.snapshot()['State']=='ERROR' and not manager.active()
    manager.start('retry',lambda:None);manager.thread.join()
    assert manager.snapshot()['State']=='FINISHED'


def test_route_destination():
    from route_history import compare
    a={'Tool':'traceroute','Output':'1 192.0.2.1 2 ms'};b=dict(a)
    assert compare(a,b)['Status']=='INCOMPARABLE'
    a['IP']='2001:0db8::1';b['IP']='2001:db8::1'
    assert compare(a,b)['Status']=='SAME_OBSERVED'


def test_zip_padded_device(tmp_path):
    from release_verify import verify
    import zipfile
    p=tmp_path/'release.zip'
    with zipfile.ZipFile(p,'w') as z:
        for name,data in [('check_dns.py',"VERSION = '23.6.0'"),('pyproject.toml','version = "23.6.0"'),('README.md','readme'),('config.json','{}'),('NUL .txt','x')]:z.writestr('dns-checker/'+name,data)
    with pytest.raises(ValueError,match='Windows'):verify(p)


def test_snapshot_atomic_failure(tmp_path,monkeypatch):
    import network_snapshot as n,local_network
    base={'Interfaces':[],'DefaultRoutes':[],'SystemDNS':[],'Status':'OK'}
    monkeypatch.setattr(local_network,'inventory',lambda:base)
    p=tmp_path/'snapshot.json'
    def fail(*args):raise OSError('link failure')
    with monkeypatch.context() as m:
        m.setattr(n.os,'link',fail)
        with pytest.raises(OSError):n.capture(p)
    assert not list(tmp_path.iterdir())
    n.capture(p);assert n.load(p)['Network']==base


def test_sequential_cancel_after_wait():
    from scheduler import run
    class Stop:
        cancelled=False
        def wait(self,delay):self.cancelled=True;return False
        def is_set(self):return self.cancelled
    r=run([{'name':'one','interval':30}],lambda _:pytest.fail('cancelled execute'),stop=Stop())
    assert r['Cancelled'] and r['Cycles']=={'one':0}


def test_ci_nested_case(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'result.xml'
    p.write_text('<testsuite><system-out><testcase name="required"/></system-out></testsuite>')
    with pytest.raises(ValueError,match='структура'):check(p,['required'])
    p.write_text('<testsuites><testsuite><testcase name="required"/></testsuite></testsuites>')
    assert check(p,['required'])==1


def test_dns_rule_inconsistent_summary():
    from test_v6 import report
    from report_rules import evaluate
    r=report();rule=[{'name':'dns','kind':'dns-min-percent','minimum':100}]
    assert evaluate(r,rule)['Status']=='PASS'
    r['Queries'][0]['Records']={}
    assert evaluate(r,rule)['Status']=='UNKNOWN'
    r['Queries'][0]['Status']='TIMEOUT';r['Summary']['Successful']=0
    assert evaluate(r,rule)['Status']=='UNKNOWN'  # устаревшее число уникальных IP
    r['Summary']['UniqueIPs']=0
    assert evaluate(r,rule)['Status']=='FAIL'

@pytest.mark.parametrize('field,row',[('UniqueIPs',{'IP':True}),('Ports',{'IP':1,'Port':443})])
def test_collector_requires_string_ip(field,row):
    from collector_validation import validate
    from test_v6 import report
    r=report();r[field]=[row]
    with pytest.raises(ValueError,match='IP'):validate(r)

def test_agent_inventory_corrupt_name_is_excluded(tmp_path):
    from observability import Store
    from agent_health import inventory
    store=Store(tmp_path/'db')
    with store.connect() as c:
        c.execute('INSERT INTO agent_heartbeat VALUES(?,?)',('bad name','2025-01-01T00:00:00+00:00'))
        c.execute('INSERT INTO agent_heartbeat VALUES(?,?)',('valid','2025-01-01T00:00:00+00:00'))
    result=inventory(store)
    assert [x['Agent'] for x in result['Agents']]==['valid']
    assert result['InvalidSampledAgents']==1


def test_agent_inventory_cancel_before_connect():
    import threading
    from cancellation import scope,Cancelled
    from agent_health import inventory
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):inventory(None)

@pytest.mark.parametrize('expected',[None,'pc',42])
def test_inventory_rejects_noniterable_or_string_expectations(expected):
    from agent_health import inventory
    with pytest.raises(ValueError,match='список'):inventory(None,expected=expected)


def test_inventory_bounds_expected_iterable(tmp_path):
    from observability import Store
    from agent_health import inventory
    def values():
        for i in range(2001):yield f'agent-{i:04}'
        pytest.fail('unbounded expected agent iteration')
    result=inventory(Store(tmp_path/'db'),expected=values())
    assert result['Truncated'] and len(result['Agents'])==400


def test_inventory_sanitizes_invalid_timestamp(tmp_path):
    from observability import Store
    from agent_health import inventory
    store=Store(tmp_path/'db')
    with store.connect() as c:c.execute('INSERT INTO agent_heartbeat VALUES(?,?)',('pc','invalid'))
    row=inventory(store)['Agents'][0]
    assert row['HeartbeatUTC'] is None and row['HeartbeatStatus']=='UNKNOWN'


def test_overview_queue_health_partitions_and_redacts(tmp_path):
    import datetime as dt,json
    from observability import Store
    from operations_center import overview
    from test_v6 import report
    now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc);store=Store(tmp_path/'db')
    for i in range(4):
        ident=store.put(report(),collector='https://collector.example')
        next_try=[0,now.timestamp()+60,now.timestamp()+120,'broken'][i]
        error=['','IN_FLIGHT','private-error',''][i]
        with store.connect() as c:c.execute('UPDATE outbox SET next_try=?,last_error=? WHERE id=?',(next_try,error,ident))
    result=overview(store,now=now)
    assert result['QueueHealth']['Collector']=={'Pending':4,'Due':1,'InFlight':1,'Deferred':1,'Invalid':1}
    assert 'private-error' not in json.dumps(result) and 'collector.example' not in json.dumps(result)


def test_overview_reads_single_snapshot(tmp_path,monkeypatch):
    from observability import Store
    from operations_center import overview
    store=Store(tmp_path/'db');original=store.connect;calls=[]
    def connect():
        calls.append(1);return original()
    monkeypatch.setattr(store,'connect',connect)
    result=overview(store,expected=['pc'])
    assert len(calls)==1 and result['Agents'][0]['Agent']=='pc'


def test_overview_cancel_before_connection():
    import threading
    from cancellation import scope,Cancelled
    from operations_center import overview
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):overview(None)


def test_route_oversize_output_not_partial_text_evidence():
    from route_history import hops,compare
    r={'Tool':'traceroute','IP':'192.0.2.1','Output':'x'*20000+'\n1 192.0.2.1 1 ms'}
    assert hops(r)==[] and compare(r,r)['Status']=='INCONCLUSIVE'


def test_route_shared_missing_ttl_remains_partial():
    from route_history import compare
    r={'Tool':'traceroute','IP':'192.0.2.1','Output':'1 192.0.2.2 1 ms\n3 192.0.2.1 2 ms'}
    result=compare(r,r)
    assert result['Status']=='SAME_OBSERVED' and result['Partial'] and result['UnobservedHops']==[2]


def test_route_mtr_excessive_hops_not_evidence():
    import json
    from route_history import hops
    r={'Tool':'mtr','Output':json.dumps({'report':{'hubs':[{'count':1,'host':'192.0.2.1'}]*65}})}
    assert hops(r)==[]


@pytest.mark.parametrize('limit',[True,0,65])
def test_route_index_limit_guard(limit):
    from route_history import index_routes
    with pytest.raises(ValueError,match='Лимит'):index_routes({},limit)


@pytest.mark.parametrize('extra',[{'Status':'UNKNOWN'},{'Errors':'broken'},{'Errors':['bad\nerror']},{'Errors':['x'*513]},{'Status':'OK','Errors':['failure']}])
def test_snapshot_invalid_health_metadata(extra):
    from network_snapshot import validate_network
    net={'Interfaces':[],'DefaultRoutes':[],'SystemDNS':[],**extra}
    with pytest.raises(ValueError):validate_network(net)


def test_snapshot_total_address_budget():
    from network_snapshot import validate_network
    net={'Interfaces':[{'Name':str(i),'Up':True,'Addresses':['192.0.2.1']*1000} for i in range(11)],'DefaultRoutes':[],'SystemDNS':[]}
    with pytest.raises(ValueError,match='Слишком много IP снимка'):validate_network(net)


def test_snapshot_cancel_during_address_validation(monkeypatch):
    import threading,ipaddress
    from network_snapshot import validate_network
    from cancellation import scope,Cancelled
    stop=threading.Event();calls=[];original=ipaddress.ip_address
    def address(value):
        calls.append(value);result=original(value);stop.set();return result
    monkeypatch.setattr(ipaddress,'ip_address',address)
    with scope(stop),pytest.raises(Cancelled):
        validate_network({'Interfaces':[{'Name':'eth0','Up':True,'Addresses':['192.0.2.1','192.0.2.2']}],'DefaultRoutes':[],'SystemDNS':[]})
    assert calls==['192.0.2.1']


@pytest.mark.parametrize('field,value',[('attempts',2**31-1),('last_error','private\x00error'),('last_error','x'*129),('next_try',1e13)])
def test_overview_matches_queue_claim_metadata(tmp_path,field,value):
    from observability import Store
    from operations_center import overview
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report(),collector='https://collector.example')
    with store.connect() as c:c.execute('UPDATE outbox SET '+field+'=? WHERE id=?',(value,ident))
    assert overview(store)['QueueHealth']['Collector']=={'Pending':1,'Due':0,'InFlight':0,'Deferred':0,'Invalid':1}


@pytest.mark.parametrize('stamp',['2026-01-01T00:00:00+01:00','2026-01-01T00:00:00','not a date'])
def test_overview_invalid_received_not_displayed_as_timestamp(tmp_path,stamp):
    from observability import Store
    from operations_center import overview
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',(stamp,ident))
    r=overview(store)
    assert r['LatestReportUTC'] is None and r['InvalidLatestReportTimestamp']
    assert r['InvalidAgentTimestamps']==1 and r['Agents'][0]['ReportStatus']=='UNKNOWN'
