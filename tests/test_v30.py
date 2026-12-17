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
    from cancellation import scope,Cancelled
    from trust_chain import chain
    stop=threading.Event();anchors=['123 13 2 '+'ab'*32];calls=[]
    def request(owner,kind):
        calls.append(owner);stop.set();return dns.message.make_response(dns.message.make_query(owner,kind))
    with scope(stop):
        with pytest.raises(Cancelled):chain(request,'example.com','A',anchors)
        with pytest.raises(Cancelled):chain(request,'example.com','A',anchors)
    assert len(calls)==1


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

def test_dashboard_duplicate_basic_auth(tmp_path):
    import base64
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    token='r'*32;auth='Basic '+base64.b64encode(('checker:'+token).encode()).decode()
    with TestClient(create_app(tmp_path/'db',token)) as c:
        assert c.get('/',headers=[('Authorization',auth),('Authorization',auth)]).status_code==400


@pytest.mark.parametrize('header,value,status',[('Content-Type','text/plain',415),('Content-Encoding','gzip',415),('Content-Length','invalid',400),('Content-Length','9999999',413)])
def test_ingest_rejects_invalid_body_headers(tmp_path,header,value,status):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    token='a'*32
    with TestClient(create_app(tmp_path/'db',agent_tokens={'local':token})) as c:
        assert c.post('/api/v1/ingest',headers={'Authorization':'Bearer '+token,header:value},content=b'{}').status_code==status


@pytest.mark.parametrize('change',[{'id':None},{'id':''},{'profile':'bad name'},{'unexpected':True}])
def test_ingest_rejects_invalid_envelope(tmp_path,change):
    import uuid
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from test_v6 import report
    token='a'*32
    body={'id':str(uuid.uuid4()),'agent':'local','profile':'default','report':report(),**change}
    with TestClient(create_app(tmp_path/'db',agent_tokens={'local':token})) as c:
        assert c.post('/api/v1/ingest',headers={'Authorization':'Bearer '+token},json=body).status_code==400
        assert c.get('/api/v1/runs').json()==[]


@pytest.mark.parametrize('column,value',[('queries','broken'),('ips','<img src=x>')])
def test_dashboard_excludes_corrupt_metadata(tmp_path,column,value):
    from observability import Store
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET '+column+'=? WHERE id=?',(value,ident))
    with TestClient(create_app(store.path)) as c:
        r=c.get('/')
        assert r.status_code==200 and 'Исключены повреждённые строки: 1' in r.text and '<img src=x>' not in r.text


def test_schedule_rejects_compressed_write(tmp_path):
    import check_dns
    from web_schedule import read
    from web_dashboard import create_app
    from fastapi.testclient import TestClient
    p=tmp_path/'schedule.json'
    with TestClient(create_app(tmp_path/'db','r'*32,schedule_file=p,schedule_token='w'*32)) as c:
        headers={'X-DNS-Checker-Schedule-Token':'w'*32,'If-Match':read(p,check_dns)['Revision'],'Content-Type':'application/json','Content-Encoding':'gzip'}
        assert c.put('/api/v1/schedule',headers=headers,auth=('checker','r'*32),content=b'[]').status_code==415
        assert not p.exists()

def test_history_keyset_pagination_ties_and_filters(tmp_path):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');ids=[]
    for i in range(1,7):
        ident=f'00000000-0000-4000-8000-{i:012d}'
        store.put(report(),'pc' if i<6 else 'other',run_id=ident);ids.append(ident)
    with store.connect() as c:c.execute('UPDATE runs SET received=?',('2026-01-01T00:00:00+00:00',))
    first=store.history_page(2,agent='pc');second=store.history_page(2,agent='pc',**first['NextCursor']);third=store.history_page(2,agent='pc',**second['NextCursor'])
    assert [r['id'] for p in (first,second,third) for r in p['Rows']]==list(reversed(ids[:5]))
    assert first['HasMore'] and second['HasMore'] and not third['HasMore'] and third['NextCursor'] is None


@pytest.mark.parametrize('kw',[{'limit':True},{'limit':0},{'limit':1001},{'before_id':'bad'},{'before_received':'2026-01-01','before_id':'bad'},{'agent':'bad name'},{'domain':'example .com'}])
def test_history_page_rejects_invalid_parameters(tmp_path,kw):
    from observability import Store
    with pytest.raises(ValueError):Store(tmp_path/'db').history_page(**kw)


def test_history_api_requires_auth_and_returns_cursor(tmp_path):
    from observability import Store
    from web_dashboard import create_app
    from fastapi.testclient import TestClient
    from test_v6 import report
    store=Store(tmp_path/'db');store.put(report());store.put(report())
    with TestClient(create_app(store.path,'r'*32)) as c:
        assert c.get('/api/v1/history').status_code==401
        auth=('checker','r'*32);first=c.get('/api/v1/history',params={'limit':1},auth=auth).json()
        second=c.get('/api/v1/history',params={'limit':1,**first['NextCursor']},auth=auth).json()
        assert first['Rows'][0]['id']!=second['Rows'][0]['id'] and not second['HasMore']


def test_history_page_cursor_corruption_is_explicit(tmp_path):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report());store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',('zzzz',ident))
    page=store.history_page(1)
    assert page['HasMore'] and page['CursorInvalid'] and page['NextCursor'] is None


def layout_fixture(method=0,descriptor=False,comment=b''):
    import io,zipfile
    class NonSeekable(io.BytesIO):
        def seek(self,*args):raise OSError('non-seekable')
    stream=NonSeekable() if descriptor else io.BytesIO()
    with zipfile.ZipFile(stream,'w',compression=method) as z:
        z.comment=comment
        for name,value in [('check_dns.py',"VERSION = '40.6.0'"),('pyproject.toml','version = "40.6.0"'),('config.json','{}'),('README.md','ok')]:
            z.writestr('dns-checker/'+name,value)
    return stream.getvalue()


@pytest.mark.parametrize('method,descriptor',[(0,False),(8,False),(8,True)])
def test_release_layout_valid_variants(tmp_path,method,descriptor):
    from release_verify import verify
    p=tmp_path/'valid.zip';p.write_bytes(layout_fixture(method,descriptor,b'comment'))
    assert verify(p)['Version']=='40.6.0'


@pytest.mark.parametrize('kind',['prefix','trailer','gap','count','disk','offset','descriptor'])
def test_release_layout_rejects_unaccounted_bytes(tmp_path,kind):
    import io,struct,zipfile
    from release_verify import verify
    raw=bytearray(layout_fixture(8,kind=='descriptor'))
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        central=z.start_dir;items=z.infolist()
    end=raw.rfind(b'PK\x05\x06')
    if kind=='prefix':raw[:0]=b'prefix'
    elif kind=='trailer':raw+=b'trailer'
    elif kind=='gap':
        struct.pack_into('<I',raw,end+16,central+1);raw[central:central]=b'x'
    elif kind=='count':
        struct.pack_into('<HH',raw,end+8,len(items)+1,len(items)+1)
    elif kind=='disk':struct.pack_into('<H',raw,end+4,1)
    elif kind=='offset':
        second=raw.find(b'PK\x01\x02',central+4)
        struct.pack_into('<I',raw,second+42,items[0].header_offset)
    elif kind=='descriptor':
        i=raw.find(b'PK\x07\x08')
        assert i>=0
        raw[i+4]^=1
    p=tmp_path/'bad.zip';p.write_bytes(raw)
    with pytest.raises((ValueError,zipfile.BadZipFile)):verify(p)



@pytest.mark.parametrize('delta',[-1,1])
def test_ingest_content_length_mismatch_no_persistence(tmp_path,delta):
    import json,uuid
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from test_v6 import report
    token='a'*32
    body=json.dumps({'id':str(uuid.uuid4()),'agent':'local','profile':'default','report':report()}).encode()
    with TestClient(create_app(tmp_path/'db',agent_tokens={'local':token})) as c:
        r=c.post('/api/v1/ingest',headers={'Authorization':'Bearer '+token,'Content-Type':'application/json','Content-Length':str(len(body)+delta)},content=body)
        assert r.status_code==400 and c.get('/api/v1/runs').json()==[]
