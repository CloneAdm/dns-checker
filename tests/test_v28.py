"""Регрессии 27.1–28.0."""
import pytest


def test_comparison_context():
    from observability import compare_reports
    from test_v6 import report
    a,b=report(),report('192.0.2.2')
    for field in ('Endpoint','ActualTransport'):
        b['Queries'][0][field]='different'
        c=compare_reports(a,b)
        assert not c['Changes'][0]['ConfirmedIPChange'] and not c['LatencyChanges']
        b['Queries'][0].pop(field)
    b['Network']={'Interface':'eth1'}
    assert not compare_reports(a,b)['Changes'][0]['ConfirmedIPChange']
    a['Network']=b['Network'];assert compare_reports(a,b)['Changes'][0]['ConfirmedIPChange']


def test_collector_canonical_duplicates():
    from collector_validation import validate
    from test_v6 import report
    r=report('2001:db8::1');q=r['Queries'][0];q.update(Type='AAAA',DNS='2001:db8::53')
    validate(r)
    q['Records']['2001:0db8::1']=30
    with pytest.raises(ValueError,match='Повтор'):validate(r)
    q['Records'].pop('2001:0db8::1');r['Queries'].append({**q,'DNS':'2001:0db8::53'})
    r['Summary'].update(Queries=2,Successful=2)
    with pytest.raises(ValueError,match='Повтор'):validate(r)


def test_router_ambiguous_sections(tmp_path):
    import shutil,subprocess,check_dns
    from router_import import read
    p=tmp_path/'report.tsv'
    base='Group\tDNS\tProvider\tType\tStatus\tIPs\nGlobal\t1.1.1.1\tCF\tA\tOK\t192.0.2.1\nIP\tPing\tLoss\n'
    p.write_text(base+'IP\tPing\tLoss\n')
    with pytest.raises(ValueError,match='Повтор раздела'):read(p,'example.com',check_dns)
    if shutil.which('jq'):
        def run(text):return subprocess.run(['jq','-n','--arg','tsv',text,'--arg','id','id','--arg','agent','local','--arg','profile','default','--arg','domain','example.com','-f',str(check_dns.ROOT/'router-report.jq')],capture_output=True)
        assert run(base+'192.0.2.1\tOK\t0%\n').returncode==0
        assert run(base+'192.0.2.2\tOK\t0%\n').returncode!=0
        assert run(base+'IP\tPing\tLoss\n').returncode!=0
        assert run(base+'192.0.2.1\tOK\t0%\n192.0.2.1\tFAIL\t100%\n').returncode!=0


def test_task_inherits_cancel_context():
    import threading
    from task_manager import TaskManager
    from cancellation import current,checkpoint
    m=TaskManager();ready=threading.Event();resume=threading.Event()
    def target():
        assert current.get() is m.stop
        ready.set();assert resume.wait(2);checkpoint();pytest.fail('cancel ignored')
    m.start('context',target);assert ready.wait(2);m.cancel();resume.set();m.thread.join(2)
    assert m.snapshot()['State']=='CANCELLED' and current.get() is None


def test_scheduler_rejects_comma_domain():
    import scheduler,check_dns
    assert scheduler.validate([{'name':'one','domain':'example.com'}],check_dns)[0]['domain']=='example.com'
    with pytest.raises(ValueError,match='один домен'):scheduler.validate([{'name':'one','domain':'example.com,example.com'}],check_dns)


def test_heartbeat_invalid_receipt_timestamp(monkeypatch):
    import httpx,agent_health
    from test_v6 import config
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret');cfg=config('--collector','https://collector.example')
    def call(value):return agent_health.send(cfg,lambda **kw:httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,json={'Agent':'local','Status':'stored','Received':value})),**kw))
    assert call('2026-01-01T00:00:00+00:00')['Status']=='OK'
    for value in ('not-a-date','2026-01-01T00:00:00',None,1):assert call(value)['Status']=='ERROR'


def test_collection_preflight(tmp_path,monkeypatch):
    import json,release_collection as r
    p=tmp_path/'manifest.json'
    rows=[{'version':'27.1.0','archive':'dns-checker-public-v27.1.0.zip','sha256':'a'*64,'bytes':1},{'version':'27.2.0','archive':'dns-checker-public-v27.2.0.zip','sha256':'b'*64,'bytes':1}]
    monkeypatch.setattr(r,'verify',lambda *a:pytest.fail('archive opened before entire manifest checked'))
    for key,value in [('sha256','bad'),('bytes',True),('archive','../bad.zip')]:
        p.write_text(json.dumps({'base':'27.0.0','latest':'27.2.0','releases':[rows[0],{**rows[1],key:value}]}))
        with pytest.raises(ValueError):r.check(p)
    p.write_text(json.dumps({'base':'27.0.0','latest':'27.3.0','releases':rows}))
    with pytest.raises(ValueError):r.check(p)


def test_zip_windows_attributes(tmp_path):
    import zipfile
    from release_verify import verify
    p=tmp_path/'r.zip'
    for attributes in (0x400,0x10):
        with zipfile.ZipFile(p,'w') as z:
            for n,s in [('check_dns.py',"VERSION = '27.8.0'"),('pyproject.toml','version = "27.8.0"'),('README.md','x'),('config.json','{}')]:z.writestr('dns-checker/'+n,s)
            entry=zipfile.ZipInfo('dns-checker/bad');entry.create_system=0;entry.external_attr=attributes;z.writestr(entry,'x')
        with pytest.raises(ValueError,match='атрибуты Windows'):verify(p)


def test_anchor_unexpected_root_child(tmp_path):
    import hashlib,datetime as dt
    from root_anchors import load
    p=tmp_path/'anchors.xml';base='<TrustAnchor><Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag>123</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>'+('AB'*32)+'</Digest></KeyDigest>{}</TrustAnchor>'
    def run(extra):
        p.write_text(base.format(extra));return load(p,hashlib.sha256(p.read_bytes()).hexdigest(),dt.datetime(2026,1,1,tzinfo=dt.timezone.utc))
    assert len(run(''))==1
    with pytest.raises(ValueError,match='Неизвестный элемент'):run('<Unexpected/>')


def test_ci_duplicate_case_identity(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'result.xml'
    p.write_text('<testsuite><testcase classname="m" name="required"/><testcase classname="m" name="other"/><testcase classname="m" name="other"/></testsuite>')
    with pytest.raises(ValueError,match='идентификатор'):check(p,['required'])
    p.write_text('<testsuite><testcase classname="m" name="required"/><testcase classname="m" name="other"/><testcase classname="n" name="other"/></testsuite>')
    assert check(p,['required'])==3


@pytest.mark.parametrize('field',['resolver','record','icmp','tcp'])
def test_collector_rejects_scoped_ipv6_wire_addresses(field):
    from collector_validation import validate
    from test_v6 import report
    r=report('2001:db8::1')
    q=r['Queries'][0];q['Type']='AAAA'
    if field=='resolver':q['DNS']='fe80::1%eth0'
    elif field=='record':q['Records']={'fe80::2%eth0':30}
    elif field=='icmp':r['UniqueIPs']=[{'IP':'fe80::2%eth0'}]
    else:r['Ports']=[{'IP':'fe80::2%eth0','Port':443}]
    with pytest.raises(ValueError,match='IP'):validate(r)


@pytest.mark.parametrize('counts',[{'OK':True},{'OK':2},{'TIMEOUT':1},{'OK':1,'TIMEOUT':-1},[]])
def test_collector_rejects_inconsistent_status_counts(counts):
    from collector_validation import validate
    from test_v6 import report
    r=report();r['Summary']['StatusCounts']=counts
    with pytest.raises(ValueError,match='StatusCounts'):validate(r)


def test_collector_accepts_legacy_or_exact_status_counts():
    from collector_validation import validate
    from test_v6 import report
    r=report();assert validate(r)==r
    r['Summary']['StatusCounts']={'OK':1,'TIMEOUT':0}
    assert validate(r)==r


def test_collector_rejects_empty_requested_transport():
    from collector_validation import validate
    from test_v6 import report
    r=report();r['Queries'][0]['Transport']=''
    with pytest.raises(ValueError,match='транспорт'):validate(r)
