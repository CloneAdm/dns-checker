"""Регрессии 26.1–27.0."""
import pytest


def test_scheduled_delivery_corrupt_history(tmp_path):
    from observability import Store
    from scheduled_delivery import persist
    from test_v6 import config,report
    store=Store(tmp_path/'db');cfg=config();job={'name':'job','domain':'example.com','notify':True}
    old=store.put(report(),cfg['AgentName'],'job')
    with store.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',('{',old))
    new,state=persist(store,cfg,job,report('192.0.2.2'))
    assert state['History']=='INCOMPARABLE' and store.get(new)['Queries'][0]['Records']=={'192.0.2.2':30}
    assert len(store.list())==2


def test_dns_rule_ip_family():
    from report_rules import evaluate
    from test_v6 import report
    rules=[{'name':'dns','kind':'dns-min-percent','minimum':100}]
    assert evaluate(report(),rules)['Status']=='PASS'
    for value in ('invalid','2001:db8::1'):
        assert evaluate(report(value),rules)['Status']=='UNKNOWN'
    r=report();r['Summary']['UniqueIPs']=2
    assert evaluate(r,rules)['Status']=='UNKNOWN'


def test_web_corrupt_saved_report(tmp_path):
    from observability import Store
    from web_dashboard import create_app
    from fastapi.testclient import TestClient
    from test_v6 import report
    db=tmp_path/'db';store=Store(db);ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',('{"x":1,"x":2}',ident))
    with pytest.raises(ValueError):store.get(ident)
    with TestClient(create_app(db)) as client:
        for url in (f'/report/{ident}',f'/routes/{ident}',f'/api/v1/runs/{ident}',f'/compare?left={ident}&right={ident}'):
            assert client.get(url).status_code==409
        assert client.get('/api/v1/runs').status_code==200


def test_route_spaced_upper_bound():
    from route_history import hops
    rows=hops({'Tool':'tracert','Output':'1 < 1 ms - 3 ms + 9 ms 2.5 ms 192.0.2.1'})
    assert rows[0]['RTT_ms']==[2.5]


def test_collector_strict_bounded_ack(monkeypatch):
    import httpx,uuid,json,observability as o
    from test_v6 import config,report
    cfg=config('--collector','https://collector.example');monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret');ident=str(uuid.uuid4())
    real=httpx.Client
    def run(raw,status=200):
        monkeypatch.setattr(o.httpx,'Client',lambda **kw:real(transport=httpx.MockTransport(lambda req:httpx.Response(status,content=raw)),**kw))
        return o.agent_send(cfg,report(),ident,require_ack=True)
    good=json.dumps({'id':ident,'status':'stored'}).encode();run(good)
    for raw,status in ((b'{"id":"wrong",'+good[1:],200),(good+b' '*17000,200),(good,202)):
        with pytest.raises(ValueError):run(raw,status)


def test_heartbeat_ack_status_and_deadline(monkeypatch):
    import agent_health as a,httpx
    from test_v6 import config
    cfg=config('--collector','https://collector.example');monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret')
    def call(status):return a.send(cfg,lambda **kw:httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(status,json={'Agent':'local','Status':'stored'})),**kw))
    assert call(202)['Status']=='ERROR';assert call(200)['Status']=='OK'
    values=iter([0,100,100]);monkeypatch.setattr(a,'time',type('Clock',(),{'monotonic':staticmethod(lambda:next(values,100))}))
    assert call(200)['Status']=='ERROR'


def test_snapshot_invalid_interface_names():
    from network_snapshot import validate_network
    for name in ('',' ','eth0\n','a'*257):
        with pytest.raises(ValueError):validate_network({'Interfaces':[{'Name':name,'Up':True,'Addresses':[]}],'DefaultRoutes':[],'SystemDNS':[]})
    validate_network({'Interfaces':[{'Name':'Local Area Connection','Up':True,'Addresses':['192.0.2.1']}],'DefaultRoutes':[],'SystemDNS':[]})


def test_anchor_root_mixed_content(tmp_path):
    import hashlib,datetime as dt
    from root_anchors import load
    p=tmp_path/'a.xml';xml='<TrustAnchor>{}<Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag>123</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>'+('AB'*32)+'</Digest></KeyDigest></TrustAnchor>'
    def run(value):
        p.write_text(xml.format(value));return load(p,hashlib.sha256(p.read_bytes()).hexdigest(),dt.datetime(2026,1,1,tzinfo=dt.timezone.utc))
    assert len(run('\n '))==1
    with pytest.raises(ValueError,match='TrustAnchor'):run('unexpected')


def test_ci_rejects_dtd_and_oversize(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'result.xml';p.write_text('<!DOCTYPE testsuite [<!ENTITY n "required">]><testsuite><testcase name="&n;"/></testsuite>')
    with pytest.raises(ValueError,match='DTD'):check(p,['required'])
    p.write_bytes(b' '*16_000_001)
    with pytest.raises(ValueError,match='большой'):check(p,['required'])
    p.write_text('<testsuite><testcase name="required"/></testsuite>');assert check(p,['required'])==1


def test_collection_manifest_pin(tmp_path,monkeypatch):
    import release_collection as r,hashlib,json
    p=tmp_path/'manifest.json';p.write_text(json.dumps({'base':'26.0.0','latest':'27.0.0','releases':[{'version':'27.0.0','archive':'dns-checker-public-v27.0.0.zip','sha256':'a'*64,'bytes':1}]}))
    pin=hashlib.sha256(p.read_bytes()).hexdigest()
    monkeypatch.setattr(r,'verify',lambda *a:{'Version':'27.0.0','SHA256':'a'*64,'Bytes':1})
    assert r.check(p,pin)['ManifestHashVerified']
    assert not r.check(p)['ManifestHashVerified']
    monkeypatch.setattr(r,'verify',lambda *a:pytest.fail('archive opened before pin verification'))
    with pytest.raises(ValueError,match='SHA256'):r.check(p,'0'*64)
