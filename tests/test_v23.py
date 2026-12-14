"""Регрессии 22.1–23.0."""
import pytest


def test_parallel_cancel_between_checks():
    from parallel_schedule import run
    class Stop:
        calls=0
        def is_set(self):
            self.calls+=1
            return self.calls>=2
        def wait(self,*args):pytest.fail('cancelled wait')
    result=run([{'name':'one','interval':30}],lambda _:pytest.fail('cancelled execute'),stop=Stop())
    assert result['Cancelled'] and result['Cycles']=={'one':0}


def test_scheduler_emitter_error_not_execution_error():
    from scheduler import run
    seen=[]
    def emit(event):
        seen.append(event)
        raise RuntimeError('output failed')
    with pytest.raises(RuntimeError,match='output failed'):
        run([{'name':'job','interval':30}],lambda _:42,emit=emit)
    assert seen==[{'Task':'job','Cycle':1,'Result':42}]


def test_router_import_duplicate_ping(tmp_path):
    import check_dns
    from router_import import read
    p=tmp_path/'report.tsv'
    p.write_text('Group\tDNS\tProvider\tType\tStatus\tIPs\nGlobal\t1.1.1.1\tCF\tA\tOK\t192.0.2.1\nIP\tPing\tLoss\n192.0.2.1\tOK\t0%\n192.0.2.1\tFAIL\t100%\n')
    with pytest.raises(ValueError,match='повторного'):read(p,'example.com',check_dns)
    p.write_bytes(b'x'*1_000_001)
    with pytest.raises(ValueError,match='слишком большой'):read(p,'example.com',check_dns)


def test_trace_rejects_overflow_rtt():
    from route_history import hops
    r=hops({'Tool':'traceroute','Output':'1 192.0.2.1 '+'9'*400+' ms 2.5 ms'})
    assert r[0]['RTT_ms']==[2.5]


def test_snapshot_import_invalid_dns(tmp_path):
    import json
    from network_snapshot import load
    p=tmp_path/'snapshot.json'
    p.write_text(json.dumps({'Schema':1,'Network':{'Interfaces':[],'DefaultRoutes':[],'SystemDNS':['invalid']}}))
    with pytest.raises(ValueError):load(p)


def test_standalone_release_canonical(tmp_path):
    import zipfile
    from release_verify import verify
    p=tmp_path/'release.zip'
    with zipfile.ZipFile(p,'w') as z:
        for name,data in [('check_dns.py',"VERSION = '022.1.0'"),('pyproject.toml','version = "022.1.0"'),('README.md','readme'),('config.json','{}')]:z.writestr('dns-checker/'+name,data)
    with pytest.raises(ValueError,match='версий'):verify(p)


def test_ci_inconsistent_counts(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'report.xml'
    for attr in ('tests="2"','skipped="1"'):
        p.write_text(f'<testsuite {attr}><testcase name="real"/></testsuite>')
        with pytest.raises(ValueError,match='счётчик'):check(p,['real'])


def test_agent_health_prioritizes_configured(tmp_path):
    from observability import Store
    from agent_health import inventory
    s=Store(tmp_path/'db')
    with s.connect() as c:c.executemany('INSERT INTO agent_heartbeat VALUES (?,?)',[(f'a{i:03}','2026-01-01T00:00:00+00:00') for i in range(200)])
    result=inventory(s,expected=[f'z{i:03}' for i in range(201)])
    assert result['Truncated'] and len(result['Agents'])==400 and any(a['Agent']=='z200' for a in result['Agents'])


def test_backup_policy_validates_before_stop(tmp_path):
    import threading
    from backup_policy import run
    stop=threading.Event();stop.set()
    with pytest.raises(ValueError,match='копий'):run(tmp_path/'db',tmp_path/'backups',keep=0,stop=stop)
    assert run(tmp_path/'db',tmp_path/'backups',stop=stop)['Completed']==0


def test_rules_corrupt_nested_fields():
    from report_rules import evaluate
    from test_v6 import report
    r=report();r['Ports']=None;r['UniqueIPs']=None;r['Network']={'HTTP':[{'HTTPStatus':200},None]}
    rules=[{'name':'icmp','kind':'icmp-positive'},{'name':'tcp','kind':'tcp-open','port':443},{'name':'http','kind':'http-status','status':200}]
    assert [row['Status'] for row in evaluate(r,rules)['Results']]==['UNKNOWN']*3
    r['UniqueIPs']=[{'IP':'192.0.2.1','Ping':'OK'}];r['Network']['ScheduledProbes']={'SelectedIPs':[{}],'TotalIPs':1}
    assert evaluate(r,[rules[0]])['Status']=='UNKNOWN'
