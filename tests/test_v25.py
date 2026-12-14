"""Регрессии 24.1–25.0."""
import pytest


def test_inventory_reports_truncation(tmp_path):
    from observability import Store
    from agent_health import inventory
    s=Store(tmp_path/'db')
    with s.connect() as c:
        c.executemany('INSERT INTO agent_heartbeat VALUES (?,?)',[(f'a{i:03}','2025-01-01T00:00:00+00:00') for i in range(201)])
    assert len(inventory(s)['Agents'])==200
    assert inventory(s)['Truncated'] is True


def test_retry_skips_active_leases(tmp_path,monkeypatch):
    import time,observability as o
    from test_v6 import report,config
    db=o.Store(tmp_path/'db');cfg=config('--collector','https://collector.example')
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret')
    leased=[db.put(report(),collector=cfg['CollectorURL']) for _ in range(10)]
    ready=db.put(report(),collector=cfg['CollectorURL'])
    with db.connect() as c:
        c.executemany("UPDATE outbox SET last_error='IN_FLIGHT',next_try=? WHERE id=?",[(time.time()+120,x) for x in leased])
    sent=[];monkeypatch.setattr(o,'agent_send',lambda cfg,r,id,**kw:sent.append(id))
    assert db.deliver(cfg,force=True)['Pending']==10
    assert sent==[ready]


def test_outbox_corrupt_payload_not_sent(tmp_path,monkeypatch):
    import observability as o
    from test_v6 import report,config
    db=o.Store(tmp_path/'db');cfg=config('--collector','https://collector.example')
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret')
    ident=db.put(report(),collector=cfg['CollectorURL'])
    with db.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',('{"Summary":{},"Summary":{}}',ident))
    monkeypatch.setattr(o,'agent_send',lambda *a,**kw:pytest.fail('corrupt payload sent'))
    assert db.deliver(cfg)['Attempts']==[{'ID':ident,'Status':'PENDING','Error':'ValueError'}]


def test_metrics_invalid_dates(tmp_path):
    from observability import Store
    from test_v6 import report
    db=Store(tmp_path/'db');ident=db.put(report(),collector='https://collector.example')
    with db.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',('invalid',ident))
    text=db.metrics()
    assert 'dns_checker_stored_runs 1' in text and 'dns_checker_outbox_pending 1' in text
    assert 'dns_checker_last_timestamp_seconds NaN' in text
    assert 'dns_checker_outbox_oldest_timestamp_seconds NaN' in text
    assert 'dns_checker_profile_timestamp_seconds{agent="local",profile="default"} NaN' in text


def test_mtr_ambiguous_json():
    from route_history import hops
    base='{"report":{"hubs":[{"count":1,"host":"192.0.2.1","Avg":2}]}}'
    assert len(hops({'Tool':'mtr','Output':base}))==1
    for bad in (base+' garbage',base.replace('"count":1','"count":1,"count":2')):
        assert hops({'Tool':'mtr','Output':bad})==[]


def test_router_import_ambiguous_rows(tmp_path):
    import check_dns
    from router_import import read
    p=tmp_path/'r.tsv';head='Group\tDNS\tProvider\tType\tStatus\tIPs\n'
    for row in ('Global\t8.8.8.8\tBad\x1bname\tA\tOK\t192.0.2.1','Global\t8.8.8.8\tGood\tAAAA\tOK\t2001:0db8::1,2001:db8::1'):
        p.write_text(head+row+'\n')
        with pytest.raises(ValueError):read(p,'example.com',check_dns)
    p.write_text(head+'Global\t8.8.8.8\tGood\tA\tOK\t192.0.2.1\n')
    assert read(p,'example.com',check_dns)['Summary']['Successful']==1


def test_rules_extra_or_duplicate_ip():
    from test_v6 import report
    from report_rules import evaluate
    r=report();rule=[{'name':'icmp','kind':'icmp-positive'}]
    r['UniqueIPs']=[{'IP':'192.0.2.1','Ping':'OK'}]
    assert evaluate(r,rule)['Status']=='PASS'
    for extra in ({'IP':'192.0.2.2','Ping':'OK'},{'IP':'192.0.2.1','Ping':'OK'},{'Ping':'OK'}):
        r['UniqueIPs']=[{'IP':'192.0.2.1','Ping':'OK'},extra]
        assert evaluate(r,rule)['Status']=='UNKNOWN'


def test_ci_nested_result_marker(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'results.xml'
    for tag in ('failure','error','skipped'):
        p.write_text(f'<testsuite><testcase name="required"><system-out><{tag}/></system-out></testcase></testsuite>')
        with pytest.raises(ValueError,match='структура'):check(p,['required'])
    p.write_text('<testsuite><testcase name="required"><system-out>log</system-out></testcase></testsuite>')
    assert check(p,['required'])==1


def test_zip_component_length(tmp_path):
    import zipfile
    from release_verify import verify
    p=tmp_path/'r.zip'
    for name in ('a'*256,'я'*128):
        with zipfile.ZipFile(p,'w') as z:
            for n,s in [('check_dns.py',"VERSION = '24.9.0'"),('pyproject.toml','version = "24.9.0"'),('README.md','x'),('config.json','{}'),(name,'x')]:z.writestr('dns-checker/'+n,s)
        with pytest.raises(ValueError,match='длинный'):verify(p)


def test_incidents_corrupt_summary():
    from incidents import events
    from test_v6 import report
    good=report();bad=report();bad['Summary']['Successful']=0
    assert events(good,bad)==[]
    assert events(bad,good)==[]
    missing=report(status='TIMEOUT')
    assert events(good,missing)[0][0]=='DNS_NO_POSITIVE'
    assert events(missing,good)[0][0]=='DNS_POSITIVE_RETURNED'
