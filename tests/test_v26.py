"""Регрессии 25.1–26.0."""
import pytest


def test_audit_status_and_duplicates(tmp_path):
    from observability import Store
    from database_tools import audit
    from test_v6 import report
    db=Store(tmp_path/'db');db.put(report())
    bad=report();bad['Queries'][0]['Status']='TIMEOUT';bad['Summary']['Successful']=0;db.put(bad)
    dup=report();dup['Queries']*=2;dup['Summary'].update(Queries=2,Successful=2);db.put(dup)
    assert audit(db.path)['Inconsistent']==2


def test_rule_duplicate_dns():
    from report_rules import evaluate
    from test_v6 import report
    r=report();rules=[{'name':'dns','kind':'dns-min-percent','minimum':100}]
    assert evaluate(r,rules)['Status']=='PASS'
    r['Queries']*=2;r['Summary'].update(Queries=2,Successful=2)
    assert evaluate(r,rules)['Status']=='UNKNOWN'


def test_task_cooperative_cancel():
    from task_manager import TaskManager
    from cancellation import Cancelled
    m=TaskManager()
    def target():
        m.cancel();raise Cancelled('stop')
    m.start('test',target);m.thread.join(2)
    assert m.snapshot()['State']=='CANCELLED' and m.snapshot()['Error'] is None
    def explicit():raise Cancelled('explicit cancellation')
    m.start('test',explicit);m.thread.join(2)
    assert m.snapshot()['State']=='CANCELLED' and m.snapshot()['Error'] is None
    def unexpected():raise RuntimeError('unexpected failure')
    m.start('test',unexpected);m.thread.join(2)
    assert m.snapshot()['State']=='ERROR' and m.snapshot()['Error']=='RuntimeError'


def test_ci_skipped_suite(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'result.xml';p.write_text('<testsuite><skipped/><testcase name="required"/></testsuite>')
    with pytest.raises(ValueError,match='suite'):check(p,['required'])
    p.write_text('<testsuite><testcase name="required"/></testsuite>')
    assert check(p,['required'])==1


def test_system_route_strict_json():
    from local_network import gateways_linux,gateways_windows
    for parser in (lambda x:gateways_linux(x,4),gateways_windows):
        for raw in ('[{"dst":"default","dst":"other"}]','[null]','123'):
            with pytest.raises(ValueError):parser(raw)
    assert gateways_linux('[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]',4)[0]['Gateway']=='192.0.2.1'


def test_snapshot_route_schema():
    from network_snapshot import compare,validate_network
    def net(gateway):return {'Interfaces':[],'SystemDNS':[],'DefaultRoutes':[{'Family':6,'Gateway':gateway,'Interface':'eth0','Metric':10}],'Status':'OK'}
    assert compare({'Network':net('2001:0db8::1')},{'Network':net('2001:db8::1')})['RoutesAdded']==[]
    with pytest.raises(ValueError):validate_network(net('192.0.2.1'))
    bad=net('2001:db8::1');bad['DefaultRoutes'][0]['Metric']=True
    with pytest.raises(ValueError):validate_network(bad)


def test_route_rtt_bounds():
    from route_history import hops
    assert hops({'Tool':'tracert','Output':'1 <1.5 ms -3 ms 2.5 ms 192.0.2.1'})[0]['RTT_ms']==[2.5]


def test_live_totals_guard():
    from web_live import SCRIPT
    assert SCRIPT.index('successful!==d.Successful||queries!==d.Queries')<SCRIPT.index('rows.replaceChildren(fragment)')


def test_heartbeat_strict_ack(monkeypatch):
    import httpx
    from agent_health import send
    from test_v6 import config
    cfg=config('--collector','https://collector.example');monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret')
    def call(raw):return send(cfg,lambda **kw:httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,content=raw)),**kw))
    assert call(b'{"Agent":"local","Status":"stored"}')['Status']=='OK'
    assert call(b'{"Agent":"bad","Agent":"local","Status":"stored"}')['Status']=='ERROR'
    assert call(b' '*17000)['Status']=='ERROR'


def test_anchor_xml_mixed_content(tmp_path):
    import hashlib,datetime as dt
    from root_anchors import load
    p=tmp_path/'anchors.xml';base='<TrustAnchor><Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag>123</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>'+('AB'*32)+'</Digest></KeyDigest></TrustAnchor>'
    def run(text):
        p.write_text(text);return load(p,hashlib.sha256(p.read_bytes()).hexdigest(),dt.datetime(2026,1,1,tzinfo=dt.timezone.utc))
    assert len(run(base))==1
    for text in (base.replace('</Zone>','</Zone>unexpected'),base.replace('</KeyTag>','</KeyTag>unexpected')):
        with pytest.raises(ValueError,match='Неоднозначн'):run(text)
