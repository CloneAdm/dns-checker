"""Регрессии 28.1–29.0."""
import pytest


def test_parallel_worker_cancel_context():
    import threading
    from parallel_schedule import run
    from cancellation import scope,current,checkpoint
    stop=threading.Event()
    def execute(job):
        assert current.get() is stop
        stop.set();checkpoint()
    with scope(stop):
        result=run([{'name':'one','interval':30}],execute,workers=1)
    assert result['Cancelled'] and result['Errors']==0 and current.get() is None


def test_serial_worker_cancel_context():
    import threading
    from scheduler import run
    from cancellation import current,checkpoint,scope
    stop=threading.Event()
    def execute(job):
        assert current.get() is stop
        stop.set();checkpoint()
    with scope(stop):result=run([{'name':'one','interval':30}],execute)
    assert result['Cancelled'] and result['Errors']==0 and current.get() is None


def test_schedule_ipv6_coverage_normalized():
    from test_v6 import report
    from report_rules import evaluate
    r=report('2001:db8::1');r['Queries'][0]['Type']='AAAA';r['UniqueIPs']=[{'IP':'2001:0db8::1','Ping':'OK'}]
    r['Network']={'ScheduledProbes':{'TotalIPs':1,'SelectedIPs':['2001:db8::1']}}
    rules=[{'name':'p','kind':'icmp-positive'}]
    assert evaluate(r,rules)['Status']=='PASS'
    r['Network']['ScheduledProbes']['SelectedIPs'].append('2001:0db8::1')
    assert evaluate(r,rules)['Status']=='UNKNOWN'


def test_local_report_strict_json_roundtrip(tmp_path):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');r=report();r['Extra']={1:'one','1':'duplicate'}
    with pytest.raises(ValueError,match='ключ JSON'):store.put(r)
    r=report();nested={};r['Extra']=nested
    for _ in range(30):nested['next']={};nested=nested['next']
    with pytest.raises(ValueError,match='сложный JSON'):store.put(r)
    assert not store.list()


def test_anchor_fetch_no_redirect_even_client_default():
    import httpx,time
    from anchor_update import fetch
    visited=[]
    def handler(req):
        visited.append(str(req.url));return httpx.Response(302,headers={'Location':'https://other.example/anchor'})
    with httpx.Client(transport=httpx.MockTransport(handler),follow_redirects=True) as client:
        with pytest.raises(ValueError,match='HTTP 200'):fetch(client,'root-anchors.xml',65536,time.monotonic()+10)
    assert len(visited)==1


def test_zip_unicode_path_override(tmp_path):
    import zipfile,struct,zlib
    from release_verify import verify
    p=tmp_path/'r.zip'
    with zipfile.ZipFile(p,'w') as z:
        for n,s in [('check_dns.py',"VERSION = '28.6.0'"),('pyproject.toml','version = "28.6.0"'),('README.md','x'),('config.json','{}')]:z.writestr('dns-checker/'+n,s)
        item=zipfile.ZipInfo('dns-checker/safe.txt');payload=b'\x01'+struct.pack('<I',zlib.crc32(item.filename.encode()))+b'../outside.txt';item.extra=struct.pack('<HH',0x7075,len(payload))+payload;z.writestr(item,'x')
    with pytest.raises(ValueError,match='Альтернативное имя'):verify(p)


def test_junit_namespaced_or_multiple_outcome(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'test.xml'
    for child in ('<x:skipped xmlns:x="urn:bad"/>','<skipped/><skipped/>','<unknown/>'):
        p.write_text('<testsuite><testcase name="required">'+child+'</testcase></testsuite>')
        with pytest.raises(ValueError):check(p,['required'])
    p.write_text('<testsuite><testcase name="required"><system-out>log</system-out></testcase></testsuite>')
    assert check(p,['required'])==1


def test_anchor_package_windows_special_attributes(tmp_path,monkeypatch):
    import zipfile,root_anchors
    from anchor_update import review
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('CMS called before ZIP validation'))
    for attrs in (0x10,0x400):
        p=tmp_path/'anchors.zip'
        with zipfile.ZipFile(p,'w') as z:
            item=zipfile.ZipInfo('root-anchors.xml');item.create_system=0;item.external_attr=attrs;z.writestr(item,'xml');z.writestr('root-anchors.p7s','sig')
        with pytest.raises(ValueError,match='Недопустимая запись'):review(p,'ca','a'*64)


def test_web_schedule_duplicate_headers(tmp_path):
    import check_dns
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from web_schedule import install,read
    p=tmp_path/'schedule.json';app=FastAPI();install(app,p,'r'*32,'w'*32,lambda request:None,check_dns)
    rev=read(p,check_dns)['Revision'];headers=[('X-DNS-Checker-Schedule-Token','w'*32),('If-Match',rev),('Content-Type','application/json')]
    with TestClient(app) as c:
        for name,value in headers:
            r=c.put('/api/v1/schedule',headers=headers+[(name,value)],content='[]')
            assert r.status_code==400
        assert c.put('/api/v1/schedule',headers=headers,content='[]').status_code==200


def test_dns_rule_rejects_canonical_duplicates():
    from test_v6 import report
    from report_rules import evaluate
    rules=[{'name':'dns','kind':'dns-min-percent','minimum':100}]
    r=report('2001:db8::1');q=r['Queries'][0];q.update(Type='AAAA',DNS='2001:db8::53')
    assert evaluate(r,rules)['Status']=='PASS'
    q['Records']['2001:0db8::1']=30
    assert evaluate(r,rules)['Status']=='UNKNOWN'
    q['Records'].pop('2001:0db8::1');r['Queries'].append({**q,'DNS':'2001:0db8::53'});r['Summary'].update(Queries=2,Successful=2)
    assert evaluate(r,rules)['Status']=='UNKNOWN'
