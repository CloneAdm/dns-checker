"""Регрессии 29.1–30.0."""
import pytest


def test_audit_canonical_addresses(tmp_path):
    from observability import Store
    from database_tools import audit
    from test_v6 import report
    db=Store(tmp_path/'db');r=report('2001:db8::1');q=r['Queries'][0];q.update(Type='AAAA',DNS='2001:db8::53');db.put(r)
    assert audit(db.path)['Status']=='OK'
    q['Records']['2001:0db8::1']=30;db.put(r)
    q['Records'].pop('2001:0db8::1');r['Queries'].append({**q,'DNS':'2001:0db8::53'});r['Summary'].update(Queries=2,Successful=2);db.put(r)
    r=report('2001:db8::1');db.put(r)
    assert audit(db.path)['Inconsistent']==3


def test_chain_cancel_context():
    import threading,dns.message
    from cancellation import scope
    from trust_chain import chain
    stop=threading.Event();anchors=['123 13 2 '+'ab'*32];calls=[]
    def request(owner,kind):
        calls.append(owner);stop.set();return dns.message.make_response(dns.message.make_query(owner,kind))
    with scope(stop):
        result=chain(request,'example.com','A',anchors)
        assert result['Status']=='INCONCLUSIVE' and result['Error']=='Отменено'
        result=chain(request,'example.com','A',anchors)
    assert len(calls)==1 and result['Error']=='Отменено'


def test_heartbeat_inherited_stop(monkeypatch):
    import threading,agent_health
    from cancellation import scope
    stop=threading.Event();stop.set()
    monkeypatch.setattr(agent_health,'send',lambda *a:pytest.fail('heartbeat after cancellation'))
    with scope(stop):assert agent_health.run({},cycles=1)['Completed']==0


def test_backup_inherited_stop(monkeypatch):
    import threading,backup_policy
    from cancellation import scope
    stop=threading.Event();stop.set()
    monkeypatch.setattr(backup_policy,'rotate',lambda *a:pytest.fail('backup after cancellation'))
    with scope(stop):result=backup_policy.run('source','backup')
    assert result['Completed']==0 and result['Cancelled']


def local_extra_zip(path,files,changed):
    import struct,zipfile
    with zipfile.ZipFile(path,'w') as z:
        for name,text in files.items():
            info=zipfile.ZipInfo(name)
            if name==changed:info.extra=struct.pack('<HH',0xf00d,4)+b'test'
            z.writestr(info,text)
    raw=path.read_bytes();assert raw.count(b'\x0d\xf0\x04\x00test')==2
    path.write_bytes(raw.replace(b'\x0d\xf0\x04\x00test',b'\x75\x70\x04\x00test',1))


def test_release_local_extra(tmp_path):
    from release_verify import verify
    p=tmp_path/'r.zip';files={'dns-checker/check_dns.py':"VERSION = '29.5.0'",'dns-checker/pyproject.toml':'version = "29.5.0"','dns-checker/config.json':'{}','dns-checker/README.md':'ok'}
    local_extra_zip(p,files,'dns-checker/README.md')
    with pytest.raises(ValueError,match='Альтернативное имя'):verify(p)


def test_anchor_local_extra(tmp_path,monkeypatch):
    import root_anchors
    from anchor_update import review
    p=tmp_path/'a.zip';local_extra_zip(p,{'root-anchors.xml':'xml','root-anchors.p7s':'sig'},'root-anchors.xml')
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('CMS before header verification'))
    with pytest.raises(ValueError,match='Альтернативное имя'):review(p,'ca','a'*64)


def test_schedule_http_utf8(tmp_path):
    import check_dns
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from web_schedule import install,read
    p=tmp_path/'schedule.json';app=FastAPI();install(app,p,'r'*32,'w'*32,lambda request:None,check_dns)
    headers={'X-DNS-Checker-Schedule-Token':'w'*32,'If-Match':read(p,check_dns)['Revision'],'Content-Type':'application/json'}
    with TestClient(app) as c:
        assert c.put('/api/v1/schedule',headers=headers,content='[]'.encode('utf-16')).status_code==400
        assert c.put('/api/v1/schedule',headers=headers,content=b'[]').status_code==200


def test_collector_ambiguous_auth_and_encoding(tmp_path):
    import json,uuid
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from test_v6 import report
    token='t'*32
    app=create_app(tmp_path/'db', 'r'*32, {'local':token})
    body=json.dumps({'id':str(uuid.uuid4()),'agent':'local','profile':'default','report':report()})
    headers=[('Authorization','Bearer '+token),('Content-Type','application/json')]
    with TestClient(app) as c:
        dup=headers+[('Authorization','Bearer '+token)]
        assert c.post('/api/v1/ingest',headers=dup,content=body).status_code==400
        assert c.post('/api/v1/heartbeat/local',headers=dup).status_code==400
        assert c.post('/api/v1/ingest',headers=headers,content=body.encode('utf-16')).status_code==400
        assert c.post('/api/v1/ingest',headers=headers,content=body.encode()).status_code==200


def test_corrupt_webhook_never_signed(tmp_path,monkeypatch):
    import notification_queue as n
    from observability import Store
    from test_v6 import config,report
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://hook.example');monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    db=Store(tmp_path/'db');ident=db.put(report(),notification=(n.destination()[2],{}))
    with db.connect() as c:c.execute('UPDATE notifications SET body=? WHERE id=?',('{"id":"wrong"}',ident))
    def network(**kw):pytest.fail('invalid notification signed or sent')
    result=n.deliver(db,config(),client_factory=network)
    assert result['Pending']==1 and result['Attempts'][0]['Status']=='PENDING'


def test_anchor_compare_one_instant(monkeypatch):
    import anchor_update
    times=[]
    def review(path,ca,pin,expected,now):
        times.append(now);return {'DS':['same'],'SHA256':str(path)}
    monkeypatch.setattr(anchor_update,'review',review)
    assert anchor_update.compare_candidates('before','after','ca','pin')['Status']=='UNCHANGED'
    assert len(times)==2 and times[0] is times[1] and times[0].utcoffset() is not None

def test_heartbeat_explicit_stop_inside_send(monkeypatch):
    import threading,agent_health
    from cancellation import current,checkpoint
    stop=threading.Event();calls=[]
    def send(cfg):
        assert current.get() is stop
        calls.append(cfg);stop.set();checkpoint()
    monkeypatch.setattr(agent_health,'send',send)
    assert agent_health.run({},stop=stop)=={'Completed':0,'Errors':0,'Last':None}
    assert calls==[{}]
