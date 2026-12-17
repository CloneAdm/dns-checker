"""Регрессии центра мониторинга 10.0."""
import threading
import pytest
import check_dns as d
from test_v6 import config, report


def test_parallel_schedule():
    from parallel_schedule import run
    barrier = threading.Barrier(2)
    events = []
    def execute(job):
        barrier.wait(3)
        return job['name']
    jobs = [{'name': n, 'interval': 30} for n in ('a', 'b')]
    result = run(jobs, execute, emit=events.append, workers=2)
    assert result['Errors'] == 0 and result['Cycles'] == {'a': 1, 'b': 1}
    assert {e['Result'] for e in events} == {'a', 'b'}
    stop = threading.Event(); stop.set()
    assert run(jobs, lambda _: pytest.fail('запуск'), stop=stop)['Cancelled']


def test_schedule_probes(monkeypatch):
    import scheduler, scheduled_probes, network_tools
    job = scheduler.validate([{'name':'a','domain':'example.com','icmp':True,'http':True,'ports':[443,443]}],d)[0]
    assert job['ports']==[443]
    with pytest.raises(ValueError):scheduler.validate([{**job,'ports':[0]}],d)
    rows=[{'Status':'OK','Records':{'192.0.2.1':30}}]
    monkeypatch.setattr(d,'ping_ip',lambda c,ip:{'Ping':'OK'})
    monkeypatch.setattr(d,'tcp_check',lambda c,ip,p:{'IP':ip,'Port':p,'Status':'OPEN'})
    monkeypatch.setattr(network_tools,'web_check',lambda c,url:{'URL':url,'Status':'OK'})
    result=scheduled_probes.measure(config(),d,job,rows)
    assert result['ICMP'][0]['Ping']=='OK' and result['TCP'][0]['Port']==443 and result['HTTP'][0]['URL']=='https://example.com'


def test_notification_retry(tmp_path, monkeypatch):
    import notification_queue as n
    from observability import Store
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://example.com/hook')
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    cfg={**config(),'Webhook':True};r=report();store=Store(tmp_path/'db')
    ident=store.put(r,notification=n.event(cfg,r,{'Changes':[{'ConfirmedIPChange':True}]}))
    calls=[]
    class Client:
        def __init__(self,**kw):pass
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def stream(self,method,url,**kw):
            from contextlib import nullcontext
            assert method=='POST'
            calls.append(kw)
            if len(calls)==1:raise OSError('secret')
            return nullcontext(type('Response',(),{'raise_for_status':lambda self:None})())
    assert n.deliver(store,cfg,client_factory=Client)['Pending']==1
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://other.example/hook')
    assert not n.deliver(store,cfg,True,Client)['Attempts']
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://example.com/hook')
    assert n.deliver(store,cfg,True,Client)['Pending']==0
    assert calls[0]['content']==calls[1]['content'] and calls[1]['headers']['Idempotency-Key']==ident
    assert n.status(store)['Delivered']==1


def test_live_sse(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from observability import Store
    path=tmp_path/'db';Store(path).put(report())
    c=TestClient(create_app(path,'a'*32));auth=('checker','a'*32)
    assert c.get('/api/v1/live?samples=1').status_code==401
    r=c.get('/api/v1/live?samples=1',auth=auth)
    assert r.status_code==200 and 'text/event-stream' in r.headers['content-type'] and 'data: ' in r.text and 'RecentRuns' in r.text
    assert c.get('/api/v1/live?samples=61',auth=auth).status_code==400
    assert 'textContent' in c.get('/live.js',auth=auth).text


def test_route_view(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from observability import Store
    r=report();r['Network']={'Routes':[{'IP':'192.0.2.1','Tool':'traceroute','Output':' 1  192.0.2.2  4.1 ms\n 2  * * *\n 3  192.0.2.1  10 ms'}]}
    path=tmp_path/'db';ident=Store(path).put(r)
    c=TestClient(create_app(path,'a'*32));auth=('checker','a'*32)
    assert c.get('/routes/'+ident).status_code==401
    response=c.get('/routes/'+ident,auth=auth)
    assert response.status_code==200 and '192.0.2.2' in response.text and 'Не наблюдался' in response.text


def test_network_snapshot(tmp_path,monkeypatch):
    import network_snapshot as n, local_network
    base={'Interfaces':[{'Name':'eth0','Up':True,'Addresses':['192.0.2.1']}],'DefaultRoutes':[],'SystemDNS':['192.0.2.2'],'Status':'OK'}
    monkeypatch.setattr(local_network,'inventory',lambda:base)
    path=tmp_path/'before.json';n.capture(path)
    with pytest.raises(FileExistsError):n.capture(path)
    after={'Network':{**base,'SystemDNS':['10.0.0.1'],'Status':'PARTIAL'}}
    result=n.compare(n.load(path),after)
    assert result['DNSAdded']==['10.0.0.1'] and result['DNSRemoved']==['192.0.2.2'] and result['Partial']


def test_database_backup(tmp_path):
    from database_tools import backup, inspect
    from observability import Store
    original=tmp_path/'source';target=tmp_path/'backup';restored=tmp_path/'restore'
    store=Store(original);ident=store.put(report(),collector='https://example.com')
    with store.connect() as conn:
        assert conn.execute('PRAGMA journal_mode').fetchone()[0]=='wal'
        assert backup(original,target)['Counts']['runs']==1
    assert inspect(target)['Counts']['outbox']==1
    assert backup(target,restored)['Counts']['runs']==1 and Store(restored).get(ident)==store.get(ident)
    before=target.read_bytes()
    with pytest.raises(FileExistsError):backup(original,target)
    assert target.read_bytes()==before


def test_router_relay(tmp_path):
    import uuid
    from observability import Store
    from router_relay import enqueue
    path=tmp_path/'r.tsv';path.write_text('Group\tDNS\tProvider\tType\tStatus\tIPs\nGlobal\t1.1.1.1\tCloudflare\tA\tOK\t192.0.2.1\n',encoding='utf-8')
    store=Store(tmp_path/'db');ident=str(uuid.uuid4())
    args=(store,d,path,'example.com','router','router-lite',ident)
    assert enqueue(*args,'https://example.com')['ID']==ident
    enqueue(*args,'https://example.com')
    assert store.pending()['Pending']==1 and len(store.list())==1
    with pytest.raises(ValueError):enqueue(*args,'https://other.example')


def test_rules():
    import report_rules as rr
    r=report();rules=[{'name':'dns','kind':'dns-min-percent','minimum':100},{'name':'http','kind':'http-status','status':200}]
    assert rr.evaluate(r,rules)['Status']=='UNKNOWN'
    r['Network']={'HTTP':[{'HTTPStatus':200}]}
    assert rr.evaluate(r,rules)['Status']=='PASS'
    r['Network']['HTTP'][0]['HTTPStatus']=503
    assert rr.evaluate(r,rules)['Status']=='FAIL'
    with pytest.raises(ValueError):rr.evaluate(r,[{'name':'run','kind':'shell','command':'echo hi'}])

def test_sse_snapshot_rejects_invalid_counters():
    from web_live import snapshot
    row={'received':'2026-01-01','agent':'local','profile':'default','domain':'example.com','queries':2,'successful':1}
    assert snapshot([row])['Successful']==1
    for value in (-1,True,'2',100001):
        assert snapshot([{**row,'queries':value}])=={'Error':'INVALID_SNAPSHOT'}


def test_sse_corrupt_database_row_is_not_success(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from observability import Store
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET queries=? WHERE id=?',('invalid',ident))
    with TestClient(create_app(store.path,'a'*32)) as c:
        r=c.get('/api/v1/live?samples=1',auth=('checker','a'*32))
    assert r.status_code==200 and 'INVALID_SNAPSHOT' in r.text

def test_router_import_rejects_ambiguous_loss(tmp_path):
    from router_import import read
    p=tmp_path/'r.tsv'
    for loss in ('nan%','1e1%','10','+10%'):
        p.write_text('Group\tDNS\tProvider\tType\tStatus\tIPs\nGlobal\t1.1.1.1\tDNS\tA\tOK\t192.0.2.1\nIP\tPing\tLoss\n192.0.2.1\tPARTIAL\t'+loss+'\n',encoding='utf-8')
        with pytest.raises(ValueError):read(p,'example.com',d)


def test_router_import_cancel_before_file_access(tmp_path):
    from router_import import read
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        read(tmp_path/'missing.tsv','example.com',d)

@pytest.mark.parametrize('parallel',[False,True])
@pytest.mark.parametrize('jobs',[[{'name':'x','interval':30},{'name':'x','interval':30}],[{'name':'x','interval':0}]])
def test_scheduler_rejects_invalid_runtime_jobs(parallel,jobs):
    import scheduler,parallel_schedule
    run=parallel_schedule.run if parallel else scheduler.run
    with pytest.raises(ValueError):
        run(jobs,lambda _:pytest.fail('invalid job executed'))

@pytest.mark.parametrize('telegram',[False,True])
def test_oversize_notification_never_sent(tmp_path,monkeypatch,telegram):
    import telegram_queue as t,notification_queue as n
    from observability import Store
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://hook.example')
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc')
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42')
    store=Store(tmp_path/'db')
    ident=store.put(report(),telegram_notice=(t.destination()[2],'test') if telegram else None,notification=None if telegram else (n.destination()[2],{}))
    table='telegram_outbox' if telegram else 'notifications'
    with store.connect() as c:c.execute('UPDATE '+table+' SET body=? WHERE id=?',('x'*70000,ident))
    result=(t if telegram else n).deliver(store,config(),client_factory=lambda **kw:pytest.fail('oversize notification sent'))
    assert result['Pending']==1 and result['Attempts'][0]['Status']=='PENDING'

def test_webhook_does_not_read_response_body(tmp_path,monkeypatch):
    import httpx,notification_queue as n
    from observability import Store
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://hook.example')
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    store=Store(tmp_path/'db');store.put(report(),notification=(n.destination()[2],{}))
    class NeverRead(httpx.SyncByteStream):
        def __iter__(self):pytest.fail('response body read')
    def client(**kw):
        return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,stream=NeverRead())),**kw)
    assert n.deliver(store,config(),client_factory=client)['Pending']==0

@pytest.mark.parametrize('mode',['group','type','transport'])
def test_scheduler_rejects_nonstr_modes(mode):
    import scheduler
    with pytest.raises(ValueError,match='режим'):
        scheduler.validate([{'name':'a','domain':'example.com',mode:{}}],d)


@pytest.mark.parametrize('parallel',[False,True])
def test_scheduler_runtime_plan_isolated_from_callback(parallel):
    import scheduler,parallel_schedule
    run=parallel_schedule.run if parallel else scheduler.run
    jobs=[{'name':'a','interval':30,'ports':[443]}]
    def execute(job):
        job['name']='changed';job['ports'].append(80);job['interval']=0
        return 'ok'
    result=run(jobs,execute)
    assert result['Cycles']=={'a':1} and jobs==[{'name':'a','interval':30,'ports':[443]}]


@pytest.mark.parametrize('parallel',[False,True])
def test_scheduler_runtime_rejects_implicit_probe_consent(parallel):
    import scheduler,parallel_schedule
    run=parallel_schedule.run if parallel else scheduler.run
    with pytest.raises(ValueError,match='notify'):
        run([{'name':'a','interval':30,'notify':'false'}],lambda _:pytest.fail('invalid job executed'))


def test_scheduled_probes_validate_direct_call():
    import scheduled_probes
    with pytest.raises(ValueError,match='ports'):
        scheduled_probes.measure(config(),d,{'ports':[0]},[])


def test_schedule_load_cancel_before_file_access(tmp_path):
    import scheduler,threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):scheduler.load(tmp_path/'missing',d)


def test_scheduled_persistence_explicit_stop_reaches_transaction(tmp_path,monkeypatch):
    import threading,incidents,scheduled_delivery
    from cancellation import Cancelled
    from observability import Store
    stop=threading.Event();store=Store(tmp_path/'db');original=incidents.insert
    def interrupted(*args):
        original(*args);stop.set()
    monkeypatch.setattr(incidents,'insert',interrupted)
    with pytest.raises(Cancelled):
        scheduled_delivery.persist(store,config(),{'name':'task','domain':'example.com'},report(),stop=stop)
    assert not store.list()

@pytest.mark.parametrize('maximum,status',[(12,'PASS'),(11,'FAIL')])
def test_dns_p95_latency_rule(maximum,status):
    from report_rules import evaluate
    result=evaluate(report(),[{'name':'latency','kind':'dns-p95-ms','maximum_ms':maximum}])['Results'][0]
    assert result['Observed']==12 and result['Status']==status


@pytest.mark.parametrize('value',[None,True,-1])
def test_dns_p95_requires_all_positive_latencies(value):
    from report_rules import evaluate
    r=report();r['Queries'][0]['DNS_ms']=value
    assert evaluate(r,[{'name':'latency','kind':'dns-p95-ms','maximum_ms':20}])['Status']=='UNKNOWN'


def test_dns_p95_nearest_rank_and_duplicate_identity():
    from report_rules import evaluate
    r=report();r['Queries']=[{**r['Queries'][0],'DNS':f'192.0.2.{i}','DNS_ms':i} for i in range(1,21)]
    r['Summary'].update(Queries=20,Successful=20)
    rule=[{'name':'latency','kind':'dns-p95-ms','maximum_ms':19}]
    assert evaluate(r,rule)['Results'][0]['Observed']==19
    r['Queries'][1]['DNS']=r['Queries'][0]['DNS']
    assert evaluate(r,rule)['Status']=='UNKNOWN'


@pytest.mark.parametrize('elapsed,expected',[(10,'PASS'),(30,'FAIL'),(None,'UNKNOWN')])
def test_http_latency_rule(elapsed,expected):
    from report_rules import evaluate
    r=report();r['Network']={'HTTP':[{'HTTPStatus':200,'Elapsed_ms':elapsed}]}
    assert evaluate(r,[{'name':'web','kind':'http-max-ms','maximum_ms':20}])['Status']==expected


@pytest.mark.parametrize('tls,expected',[({'Status':'OK','Days':30},'PASS'),({'Status':'EXPIRING','Days':3},'FAIL'),({'Status':'ERROR','Days':100},'UNKNOWN')])
def test_tls_min_days_rule(tls,expected):
    from report_rules import evaluate
    r=report();r['Network']={'HTTP':[{'HTTPStatus':200,'TLS':tls}]}
    assert evaluate(r,[{'name':'tls','kind':'tls-min-days','minimum_days':14}])['Status']==expected



def test_scheduler_save_cancel_before_atomic_replace(tmp_path,monkeypatch):
    import os,scheduler
    from cancellation import scope,Cancelled
    stop=threading.Event()
    path=tmp_path/'schedule.json';path.write_bytes(b'original')
    original=os.fsync
    def sync(fd):
        original(fd);stop.set()
    monkeypatch.setattr(os,'fsync',sync)
    with scope(stop),pytest.raises(Cancelled):
        scheduler.save(path,[{'name':'a','domain':'example.com'}],d)
    assert path.read_bytes()==b'original' and list(tmp_path.iterdir())==[path]


def test_scheduled_probe_cancel_during_row_iteration():
    import scheduled_probes
    from cancellation import Cancelled
    stop=threading.Event()
    def rows():
        stop.set()
        yield {'Status':'OK','Records':{'192.0.2.1':30}}
        pytest.fail('cancelled probe consumed another row')
    with pytest.raises(Cancelled):
        scheduled_probes.measure(config(),d,{},rows(),stop=stop)


def test_scheduled_probe_bounded_records():
    import scheduled_probes
    with pytest.raises(ValueError,match='DNS-записи'):
        scheduled_probes.measure(config(),d,{},[{'Status':'OK','Records':{str(i):1 for i in range(4097)}}])


def test_web_schedule_rejects_directory_before_read(tmp_path):
    from web_schedule import read
    with pytest.raises(ValueError,match='обычный файл'):
        read(tmp_path,d)


def test_web_schedule_read_cancel_before_io(tmp_path):
    from web_schedule import read
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):read(tmp_path/'missing',d)


@pytest.mark.parametrize('row',[
    'Global\tfe80::1%eth0\tDNS\tAAAA\tOK\t2001:db8::1',
    'Global\t8.8.8.8\tDNS\tAAAA\tOK\tfe80::1%eth0',
    'Global\t8.8.8.8\tDNS\tA\tOK\t'+','.join(['192.0.2.1']*4097)])
def test_router_import_rejects_unportable_or_excessive_addresses(tmp_path,row):
    from router_import import read
    p=tmp_path/'r.tsv';p.write_text('Group\tDNS\tProvider\tType\tStatus\tIPs\n'+row+'\n',encoding='utf-8')
    with pytest.raises(ValueError):read(p,'example.com',d)


def test_router_import_requires_regular_file(tmp_path):
    from router_import import read
    with pytest.raises(ValueError):read(tmp_path,'example.com',d)


@pytest.mark.parametrize('agent,profile,ident',[('bad name','router','00000000-0000-0000-0000-000000000000'),('router','bad name','00000000-0000-0000-0000-000000000000'),('router','router',None)])
def test_router_relay_rejects_identity_before_file_access(monkeypatch,agent,profile,ident):
    import router_relay
    monkeypatch.setattr(router_relay,'read',lambda *a:pytest.fail('invalid identity opened file'))
    with pytest.raises(ValueError):router_relay.enqueue(None,d,None,'example.com',agent,profile,ident,'https://collector.example')
