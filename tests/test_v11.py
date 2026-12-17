"""Регрессии накопительных релизов 10.1–11.0."""
import pytest
import check_dns as d
from test_v6 import config, report


def test_independent_task_managers():
    import threading
    from task_manager import TaskManager
    first, second = TaskManager(), TaskManager()
    barrier=threading.Barrier(2)
    def work(manager):
        barrier.wait(3);manager.stop.wait(3)
    first.start('Диагностика',work,(first,));second.start('Расписание',work,(second,))
    try:
        first.cancel();first.thread.join(4)
        assert first.snapshot()['State']=='CANCELLED'
        assert second.active() and not second.stop.is_set()
    finally:
        second.cancel();second.thread.join(4)
    assert second.snapshot()['State']=='CANCELLED'


def test_schedule_delivery_opt_in(tmp_path,monkeypatch):
    from observability import Store
    import scheduled_delivery as s
    import notification_queue as n
    store=Store(tmp_path/'db');cfg={**config(),'Webhook':True,'CollectorURL':'https://example.com'}
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://example.com/hook');monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    monkeypatch.setattr(n,'deliver',lambda *_: {'Pending':1})
    monkeypatch.setattr(store,'deliver',lambda *a,**kw: {'Pending':1})
    job={'name':'task','domain':'example.com'}
    s.persist(store,cfg,job,report());assert store.pending()['Pending']==0
    ident,state=s.persist(store,cfg,{**job,'notify':True,'collector':True},report('192.0.2.2'))
    assert store.get(ident) and store.pending()['Pending']==1 and n.status(store)['Pending']==1
    assert set(state)=={'Webhook','Collector'}


def test_telegram_durable_queue(tmp_path,monkeypatch):
    import telegram_queue as tq
    from observability import Store
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc');monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42')
    cfg={**config(),'Telegram':True};store=Store(tmp_path/'db');r=report()
    ident=store.put(r,telegram_notice=tq.event(cfg,r,{'Changes':[{'ConfirmedIPChange':True}]}))
    calls=[]
    class Client:
        def __init__(self,**kw):pass
        def __enter__(self):return self
        def __exit__(self,*a):pass
        def stream(self,method,url,**kw):
            import httpx
            from contextlib import nullcontext
            calls.append(kw['json'])
            if len(calls)==1:raise OSError('123:abc')
            return nullcontext(httpx.Response(200,json={'ok':True},request=httpx.Request(method,url)))
    assert tq.deliver(store,cfg,client_factory=Client)['Pending']==1
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','43');assert not tq.deliver(store,cfg,True,Client)['Attempts']
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42');assert tq.deliver(Store(store.path),cfg,True,Client)['Pending']==0
    assert calls[0]==calls[1] and ident in calls[0]['text'] and b'123:abc' not in store.path.read_bytes()


def test_incident_lifecycle(tmp_path):
    from observability import Store
    import incident_center as i
    store=Store(tmp_path/'db');ident=store.put(report(status='TIMEOUT'));kind='DNS_NO_POSITIVE'
    assert store.incidents()[0]['state']=='OPEN'
    assert i.change(store,ident,kind,'ACK')['Changed']
    assert not i.change(store,ident,kind,'ACK')['Changed']
    i.change(store,ident,kind,'CLOSED','Проверено оператором')
    with pytest.raises(ValueError):i.change(store,ident,kind,'ACK')
    i.change(store,ident,kind,'OPEN')
    assert [r['state'] for r in i.history(store,ident,kind)]==['OPEN','CLOSED','ACK']


def test_sample_availability(tmp_path):
    from observability import Store
    from availability import summarize
    store=Store(tmp_path/'db');store.put(report(),'pc','direct');store.put(report(status='TIMEOUT'),'pc','direct');store.put(report(),'pc','vpn')
    result=summarize(store,'pc','direct','example.com',interval=60)
    assert result['Reports']==2 and result['ObservedSuccessPercent']==50 and result['Coverage']['MissingSlots']>0
    assert summarize(store,'missing','direct','example.com')['ObservedSuccessPercent'] is None
    rules=[{'name':'http','kind':'http-status','status':200}]
    assert summarize(store,'pc','direct','example.com',rules=rules)['Checks']['UNKNOWN']==2
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    c=TestClient(create_app(store.path,'a'*32));url='/api/v1/availability?agent=pc&profile=direct&domain=example.com'
    assert c.get(url).status_code==401 and c.get(url,auth=('checker','a'*32)).json()['Reports']==2


def test_backup_rotation(tmp_path):
    from observability import Store
    from backup_policy import rotate
    store=Store(tmp_path/'db');store.put(report());directory=tmp_path/'backups';directory.mkdir();unrelated=directory/'manual.sqlite3';unrelated.write_text('keep')
    a=rotate(store.path,directory,1);b=rotate(store.path,directory,1)
    from pathlib import Path
    assert not Path(a['Path']).exists() and Path(b['Path']).exists() and unrelated.read_text()=='keep'
    assert b['Counts']['runs']==1 and len(b['Removed'])==1


def test_router_agent_jq(tmp_path):
    import shutil,subprocess,json,uuid,os
    if os.name=='nt':pytest.skip('POSIX shell integration runs on Linux/macOS')
    if not shutil.which('jq') or not shutil.which('sh'):pytest.skip('Нужны jq и sh')
    from observability import Store
    p=tmp_path/'report.tsv';p.write_text('Group\tDNS\tProvider\tType\tStatus\tIPs\nGlobal\t1.1.1.1\tCloudflare\tA\tOK\t192.0.2.1\nGlobal\t9.9.9.9\tQuad9\tA\tTIMEOUT\t-\n\nIP\tPing\tLoss\n192.0.2.1\tOK\t0%\n')
    ident=str(uuid.uuid4());args=['jq','-n','--rawfile','tsv',str(p),'--arg','id',ident,'--arg','agent','router','--arg','profile','router-lite','--arg','domain','example.com','-f',str(d.ROOT/'router-report.jq')]
    envelope=json.loads(subprocess.check_output(args,text=True));store=Store(tmp_path/'db')
    assert store.put(envelope['report'],'router','router-lite',ident)==ident
    assert envelope['report']['Summary']['Successful']==1 and envelope['report']['UniqueIPs'][0]['Loss_pct']==0
    subprocess.run(['sh','-n',str(d.ROOT/'router-agent.sh')],check=True)
    assert 'retry' in subprocess.check_output(['sh',str(d.ROOT/'router-agent.sh'),'--help'],text=True)


def test_agent_heartbeat(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    c=TestClient(create_app(tmp_path/'db','r'*32,{'one':'a'*32,'two':'b'*32}))
    url='/api/v1/heartbeat/one';assert c.post(url,headers={'Authorization':'Bearer '+'b'*32}).status_code==401
    assert c.post(url,headers={'Authorization':'Bearer '+'a'*32}).json()['Status']=='stored'
    assert c.get('/api/v1/agents').status_code==401
    rows=c.get('/api/v1/agents',auth=('checker','r'*32)).json()['Agents']
    assert rows[0]['Agent']=='one' and rows[0]['HeartbeatStatus']=='FRESH' and rows[0]['ReportStatus']=='UNKNOWN'
    assert rows[1]['HeartbeatStatus']=='UNKNOWN'


def test_web_schedule_editor(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from scheduler import exclusive
    path=tmp_path/'schedule.json';db=tmp_path/'db';auth=('checker','r'*32);url='/api/v1/schedule'
    assert TestClient(create_app(db)).get(url).status_code==404
    c=TestClient(create_app(db,'r'*32,schedule_file=path,schedule_token='w'*32))
    assert c.get(url).status_code==401
    rev=c.get(url,auth=auth).json()['Revision'];jobs=[{'name':'home','domain':'example.com','interval':60}]
    headers={'X-DNS-Checker-Schedule-Token':'w'*32,'If-Match':rev}
    assert c.put(url,json=jobs,auth=auth,headers={'If-Match':rev}).status_code==403
    assert c.put(url,json=jobs,auth=auth,headers={**headers,'Sec-Fetch-Site':'cross-site'}).status_code==403
    assert c.put(url,json=jobs,auth=auth,headers=headers).status_code==200
    assert c.put(url,json=jobs,auth=auth,headers=headers).status_code==409
    new_rev=c.get(url,auth=auth).json()['Revision']
    with exclusive(path):assert c.put(url,json=jobs,auth=auth,headers={**headers,'If-Match':new_rev}).status_code==409
    assert c.get('/schedule',auth=auth).status_code==200


def test_center_and_ingest_validation(tmp_path):
    import uuid
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from observability import Store
    from operations_center import overview
    db=tmp_path/'db';store=Store(db);store.put(report(status='TIMEOUT'))
    assert overview(store)['Incidents']['OPEN']==1
    c=TestClient(create_app(db,'r'*32,{'pc':'a'*32}));auth=('checker','r'*32)
    assert c.get('/api/v1/operations').status_code==401
    assert c.get('/api/v1/operations',auth=auth).json()['Reports']==1
    bad=report();bad['Queries'][0]['Records']={'not-an-ip':30}
    body={'agent':'pc','profile':'direct','id':str(uuid.uuid4()),'report':bad}
    assert c.post('/api/v1/ingest',json=body,headers={'Authorization':'Bearer '+'a'*32}).status_code==400
    assert c.post('/api/v1/ingest',json={**body,'report':report()},headers={'Authorization':'Bearer '+'a'*32}).status_code==200


def test_router_agent_https_retry(tmp_path):
    import os,sys,shutil,subprocess,ssl,threading,json
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    if sys.platform!='linux' or any(not shutil.which(x) for x in ('jq','curl','openssl','timeout','busybox')):pytest.skip('Нужны Linux, jq, curl, openssl, BusyBox')
    from observability import Store
    from collector_validation import validate
    root=tmp_path/'project';root.mkdir();spool=tmp_path/'spool';tools=tmp_path/'bin';tools.mkdir()
    for name in ('router-agent.sh','router-report.jq','check-dns-openwrt.sh','config.json'):
        shutil.copyfile(d.ROOT/name,root/name)
    (root/'config.local.json').write_text(json.dumps({'Domain':'example.com','Group':'Custom','Server':['192.0.2.53'],'Type':'A','NoPing':True}))
    mock=tools/'nslookup';mock.write_text('#!/bin/sh\nprintf "Server: 192.0.2.53\\nAddress: 192.0.2.53:53\\nName: example.com\\nAddress: 192.0.2.42\\n"\n');mock.chmod(0o755)
    cert,key=tmp_path/'cert.pem',tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);store=Store(tmp_path/'db');seen=[];token='a'*32
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_POST(self):
            if self.headers.get('Authorization')!='Bearer '+token:self.send_error(401);return
            if self.path.startswith('/api/v1/heartbeat/'):
                result={'Status':'stored'}
            else:
                body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                validate(body['report']);ident=store.put(body['report'],body['agent'],body['profile'],body['id']);seen.append(ident)
                result={'id':'wrong' if len(seen)==1 else ident,'status':'stored'}
            raw=json.dumps(result).encode();self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        server.socket=ctx.wrap_socket(server.socket,server_side=True);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        env={**os.environ,'PATH':str(tools)+os.pathsep+os.environ['PATH'],'DNS_CHECKER_USE_PATH_NSLOOKUP':'1','CURL_CA_BUNDLE':str(cert),'DNS_CHECKER_ROUTER_SPOOL':str(spool),'DNS_CHECKER_AGENT_NAME':'router','DNS_CHECKER_AGENT_TOKEN':token,'DNS_CHECKER_COLLECTOR_URL':f'https://localhost:{server.server_port}','NO_PROXY':'localhost,127.0.0.1','no_proxy':'localhost,127.0.0.1'}
        try:
            subprocess.run(['sh',str(root/'router-agent.sh'),'once','example.com'],env=env,check=True,timeout=30,capture_output=True)
            queued=list(spool.glob('*.json'));assert len(queued)==1 and token not in queued[0].read_text()
            subprocess.run(['sh',str(root/'router-agent.sh'),'retry'],env=env,check=True,timeout=30,capture_output=True)
            assert len(seen)==2 and seen[0]==seen[1] and len(store.list())==1 and not list(spool.glob('*.json'))
        finally:server.shutdown();thread.join(3)

def test_availability_oversize_payload_is_unknown(tmp_path,monkeypatch):
    from observability import Store,MAX_REPORT
    from availability import summarize
    import report_rules
    store=Store(tmp_path/'db');ident=store.put(report(),'pc','direct')
    with store.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',(' '*(MAX_REPORT+1),ident))
    monkeypatch.setattr(report_rules,'evaluate',lambda *args:pytest.fail('oversized payload evaluated'))
    rules=[{'name':'http','kind':'http-status','status':200}]
    result=summarize(store,'pc','direct','example.com',rules=rules)
    assert result['Checks']=={'PASS':0,'FAIL':0,'UNKNOWN':1}
    assert result['ObservedSuccessPercent'] is None

@pytest.mark.parametrize('explicit',[True,False])
def test_schedule_cancel_before_persistence(tmp_path,monkeypatch,explicit):
    import threading
    from cancellation import scope,Cancelled
    from observability import Store
    from scheduled_delivery import persist
    store=Store(tmp_path/'db');stop=threading.Event()
    def latest(*args):
        stop.set()
        return None
    monkeypatch.setattr(store,'latest',latest)
    job={'name':'test','domain':'example.com','notify':True}
    with scope(None if explicit else stop),pytest.raises(Cancelled):
        persist(store,config(),job,report(),stop=stop if explicit else None)
    assert store.list()==[]

@pytest.mark.parametrize('raw',[b'{"ok":false,"ok":true}',b'{"ok":true}'+b' '*65536])
def test_telegram_invalid_ack_stays_pending(tmp_path,monkeypatch,raw):
    import httpx,telegram_queue as t
    from observability import Store
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc')
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42')
    store=Store(tmp_path/'db');store.put(report(),telegram_notice=(t.destination()[2],'test'))
    def client(**kw):return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,content=raw)),**kw)
    assert t.deliver(store,config(),client_factory=client)['Pending']==1


def test_telegram_rate_limit_preserves_retry(tmp_path,monkeypatch):
    import httpx,time,telegram_queue as t
    from observability import Store
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc')
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42')
    store=Store(tmp_path/'db');store.put(report(),telegram_notice=(t.destination()[2],'test'))
    def client(**kw):return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(429,json={'parameters':{'retry_after':300}})),**kw)
    assert t.deliver(store,config(),client_factory=client)['Pending']==1
    entry=t.status(store)['Entries'][0]
    assert entry['last_error']=='RATE_LIMIT' and entry['next_try']>=time.time()+290

@pytest.mark.parametrize('field,value',[('domain','other.example'),('successful',0)])
def test_availability_index_mismatch_is_unknown(tmp_path,field,value):
    from observability import Store
    from availability import summarize
    store=Store(tmp_path/'db')
    r=report();r['Network']={'HTTP':[{'HTTPStatus':200}]}
    ident=store.put(r,'pc','direct')
    with store.connect() as c:c.execute('UPDATE runs SET '+field+'=? WHERE id=?',(value,ident))
    domain=value if field=='domain' else r['Summary']['Domain']
    result=summarize(store,'pc','direct',domain,rules=[{'name':'http','kind':'http-status','status':200}])
    assert result['Checks']=={'PASS':0,'FAIL':0,'UNKNOWN':1}

def test_availability_cancel_before_connect():
    import threading
    from cancellation import scope,Cancelled
    from availability import summarize
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        summarize(None,'pc','direct','example.com')


def test_availability_rejects_noninteger_days():
    from availability import summarize
    for value in (True,1.0,7.0):
        with pytest.raises(ValueError,match='Период'):
            summarize(None,'pc','direct','example.com',days=value)

def test_sse_snapshot_drops_unapproved_fields():
    from web_live import snapshot
    row={'received':'2026-01-01','agent':'pc','profile':'direct','domain':'example.com','queries':1,'successful':1,'secret':'not for SSE'}
    result=snapshot([row])
    assert 'secret' not in result['RecentRuns'][0] and result['Successful']==1


def test_sse_snapshot_rejects_oversize_text():
    from web_live import snapshot
    row={'received':'2026-01-01','agent':'pc','profile':'direct','domain':'x'*254,'queries':1,'successful':1}
    assert snapshot([row])=={'Error':'INVALID_SNAPSHOT'}

@pytest.mark.parametrize('note',['bad\x7f','bad\u202e'])
def test_incident_note_rejects_control_characters(tmp_path,note):
    from observability import Store
    from incident_center import change,history
    store=Store(tmp_path/'db');ident=store.put(report(status='TIMEOUT'))
    with pytest.raises(ValueError):change(store,ident,'DNS_NO_POSITIVE','ACK',note)
    assert history(store,ident,'DNS_NO_POSITIVE')==[]


def test_incident_corrupt_state_cannot_transition(tmp_path):
    from observability import Store
    from incident_center import change,history
    store=Store(tmp_path/'db');ident=store.put(report(status='TIMEOUT'))
    change(store,ident,'DNS_NO_POSITIVE','ACK')
    with store.connect() as c:c.execute("UPDATE incident_actions SET state='BROKEN'")
    with pytest.raises(ValueError,match='Повреждённое'):change(store,ident,'DNS_NO_POSITIVE','CLOSED')
    with pytest.raises(ValueError,match='Повреждённое'):history(store,ident,'DNS_NO_POSITIVE')
    with store.connect() as c:assert c.execute('SELECT count(*) FROM incident_actions WHERE run_id=?',(ident,)).fetchone()[0]==1

@pytest.mark.parametrize('channel',['Webhook','Telegram'])
def test_scheduled_delivery_propagates_explicit_stop(tmp_path,monkeypatch,channel):
    import threading,scheduled_delivery as delivery
    from cancellation import current
    from observability import Store
    stop=threading.Event();cfg={**config(),'Webhook':channel=='Webhook','Telegram':channel=='Telegram'}
    store=Store(tmp_path/'db');module=delivery.notification_queue if channel=='Webhook' else delivery.telegram_queue
    def deliver(*args):
        assert current.get() is stop
        return {'Pending':0}
    monkeypatch.setattr(module,'deliver',deliver)
    ident,status=delivery.persist(store,cfg,{'name':'task','domain':'example.com','notify':True},report(),stop=stop)
    assert store.get(ident)==report() and status[channel]=={'Pending':0}

@pytest.mark.parametrize('key,value',[('notify','false'),('collector',1)])
def test_scheduled_delivery_rejects_nonboolean_consent(key,value):
    from scheduled_delivery import persist
    class NoStore:
        def put(self,*args,**kwargs):pytest.fail('invalid consent reached persistence')
    with pytest.raises(ValueError,match='Флаги'):
        persist(NoStore(),config(),{'name':'task','domain':'example.com',key:value},report())

@pytest.mark.parametrize('corruption',['payload','index','family'])
def test_verified_availability_excludes_corruption(tmp_path,corruption):
    from observability import Store
    from availability import summarize
    store=Store(tmp_path/'db');store.put(report(),'pc','direct')
    ident=store.put(report('2001:db8::1') if corruption=='family' else report(),'pc','direct')
    with store.connect() as c:
        if corruption=='payload':c.execute('UPDATE runs SET payload=? WHERE id=?',('{',ident))
        if corruption=='index':c.execute('UPDATE runs SET successful=0 WHERE id=?',(ident,))
    result=summarize(store,'pc','direct','example.com',verify=True,interval=60)
    assert result['EvidenceMode']=='VERIFIED_PAYLOAD'
    assert result['Checks']=={'PASS':1,'FAIL':0,'UNKNOWN':1}
    assert result['Verification']['Valid']==result['Verification']['Invalid']==1
    assert result['Verification']['DNSQueries']==1 and result['Coverage']['VerifiedSlots']==1


def test_verified_availability_limit_explicit(tmp_path,monkeypatch):
    import availability
    from observability import Store
    store=Store(tmp_path/'db')
    for _ in range(3):store.put(report(),'pc','direct')
    monkeypatch.setattr(availability,'MAX_VERIFIED',2)
    result=availability.summarize(store,'pc','direct','example.com',verify=True)
    assert result['Verification']['Assessed']==2 and result['UnassessedReports']==1 and result['RuleSamplesTruncated']


def test_verified_availability_api(tmp_path):
    from observability import Store
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    store=Store(tmp_path/'db');store.put(report(),'pc','direct')
    with TestClient(create_app(store.path)) as c:
        response=c.get('/api/v1/availability',params={'agent':'pc','profile':'direct','domain':'example.com','verify':'true'})
        assert response.status_code==200 and response.json()['Verification']['Valid']==1


@pytest.mark.parametrize('value',[1,'true'])
def test_verified_availability_rejects_implicit_flag(value):
    from availability import summarize
    with pytest.raises(ValueError,match='флаг'):summarize(None,'pc','direct','example.com',verify=value)


def test_availability_window_edges_are_observed_gaps(tmp_path):
    import datetime as dt
    from observability import Store
    from availability import summarize
    now=dt.datetime(2026,1,2,tzinfo=dt.timezone.utc);store=Store(tmp_path/'db');ident=store.put(report(),'pc','direct')
    with store.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',('2026-01-01T12:00:00+00:00',ident))
    coverage=summarize(store,'pc','direct','example.com',now=now,interval=60)['Coverage']
    assert coverage['LeadingUnobservedSeconds']==coverage['TrailingUnobservedSeconds']==43200



@pytest.mark.parametrize('mode',['exception','bad_status'])
def test_verified_availability_rule_error_not_double_counted(tmp_path,monkeypatch,mode):
    import report_rules
    from observability import Store
    from availability import summarize
    store=Store(tmp_path/'db');store.put(report(),'pc','direct')
    def evaluate(*args):
        if mode=='exception':raise ValueError('bad rule observation')
        return {'Status':'INVALID'}
    monkeypatch.setattr(report_rules,'evaluate',evaluate)
    r=summarize(store,'pc','direct','example.com',verify=True,rules=[{'name':'http','kind':'http-status','status':200}])
    assert r['Checks']=={'PASS':0,'FAIL':0,'UNKNOWN':1}
    assert r['RuleEvaluationErrors']==1
    assert r['Verification']['Valid']==1 and r['Verification']['Invalid']==0
    assert r['Verification']['Assessed']==1


@pytest.mark.parametrize('stamp',['2026-01-01T12:00:00','2026-01-01T12:00:00+01:00','2026-01-01T12:00:00.1+00:00'])
def test_availability_noncanonical_received_not_counted_as_coverage(tmp_path,stamp):
    import datetime as dt
    from observability import Store
    from availability import summarize
    store=Store(tmp_path/'db');ident=store.put(report(),'pc','direct')
    with store.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',(stamp,ident))
    r=summarize(store,'pc','direct','example.com',now=dt.datetime(2026,1,2,tzinfo=dt.timezone.utc),interval=60,verify=True)
    assert r['Coverage']['InvalidTimestamps']==1 and r['Coverage']['ObservedSlots']==0
    assert r['Verification']['Invalid']==1 and r['Verification']['Valid']==0



def test_sse_slot_released_when_response_fails_before_iteration(monkeypatch):
    import asyncio
    from web_live import LimitedStreamingResponse,StreamingResponse
    async def run():
        slots=asyncio.Semaphore(1)
        async def broken(*args):
            assert slots.locked()
            raise RuntimeError('disconnect before iteration')
        monkeypatch.setattr(StreamingResponse,'__call__',broken)
        async def stream():
            pytest.fail('stream unexpectedly iterated')
            yield ''
        response=LimitedStreamingResponse(slots,stream())
        with pytest.raises(RuntimeError,match='disconnect'):
            await response({},None,None)
        assert not slots.locked()
    asyncio.run(run())


def test_sse_full_slots_return_busy_without_streaming():
    import asyncio
    from web_live import LimitedStreamingResponse
    async def run():
        slots=asyncio.Semaphore(0);messages=[]
        async def send(value):messages.append(value)
        async def stream():
            pytest.fail('busy response started streaming')
            yield ''
        await LimitedStreamingResponse(slots,stream())({'type':'http'},None,send)
        assert messages[0]['status']==503
    asyncio.run(run())


def test_sse_unavailable_store_reports_error(tmp_path,monkeypatch):
    import sqlite3
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from observability import Store
    def unavailable(*args):raise sqlite3.OperationalError('private database details')
    monkeypatch.setattr(Store,'list',unavailable)
    with TestClient(create_app(tmp_path/'db')) as c:
        r=c.get('/api/v1/live?samples=1')
    assert r.status_code==200 and '"UNAVAILABLE"' in r.text and 'private database details' not in r.text


def test_sse_duplicate_run_id_rejected():
    from web_live import snapshot
    row={'received':'2026-01-01','agent':'pc','profile':'direct','domain':'example.com','queries':1,'successful':1,'id':'same'}
    assert snapshot([row,dict(row)])=={'Error':'INVALID_SNAPSHOT'}
