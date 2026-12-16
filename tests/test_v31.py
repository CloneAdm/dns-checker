"""Регрессии 30.1–31.0."""
import pytest


def test_backup_cancel_during_copy(tmp_path,monkeypatch):
    import threading,database_tools as db
    from observability import Store
    from cancellation import scope,Cancelled
    source=Store(tmp_path/'source.sqlite3').path; target=tmp_path/'backup.sqlite3'; stop=threading.Event()
    original=db.check
    def checked(conn):
        result=original(conn);stop.set();return result
    monkeypatch.setattr(db,'check',checked)
    with scope(stop),pytest.raises(Cancelled):db.backup(source,target)
    assert not target.exists() and not list(tmp_path.glob('*.partial'))


def test_anchor_stage_cancel(tmp_path,monkeypatch):
    import threading,hashlib,httpx,root_anchors
    from anchor_update import stage
    from cancellation import scope,Cancelled
    stop=threading.Event();ca=tmp_path/'ca';ca.write_bytes(b'ca');calls=[]
    def handler(request):
        calls.append(request.url);stop.set();return httpx.Response(200,content=b'test')
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('verification after cancellation'))
    with httpx.Client(transport=httpx.MockTransport(handler)) as client,scope(stop),pytest.raises(Cancelled):
        stage(tmp_path/'candidate.zip',ca,hashlib.sha256(b'ca').hexdigest(),client)
    assert len(calls)==1 and not (tmp_path/'candidate.zip').exists()


def test_cms_missing_output(tmp_path,monkeypatch):
    import hashlib,shutil,subprocess
    from types import SimpleNamespace
    from root_anchors import load_cms
    p=tmp_path/'input';p.write_bytes(b'test');pin=hashlib.sha256(b'test').hexdigest()
    monkeypatch.setattr(shutil,'which',lambda _: 'openssl')
    monkeypatch.setattr(subprocess,'run',lambda *a,**kw:SimpleNamespace(returncode=0,stdout=b'OpenSSL 3.6.5'))
    with pytest.raises(ValueError,match='CMS'):load_cms(p,p,p,pin)


def test_zip_local_size_mismatch(tmp_path):
    import zipfile,struct
    from release_verify import check_headers
    p=tmp_path/'zip'
    with zipfile.ZipFile(p,'w') as z:z.writestr('a','data')
    raw=bytearray(p.read_bytes())
    with zipfile.ZipFile(p) as z:item=z.infolist()[0]
    check_headers(raw,item)
    struct.pack_into('<I',raw,item.header_offset+22,1)
    with pytest.raises(ValueError,match='размеры'):check_headers(raw,item)


def test_report_nonstring_keys():
    from test_v6 import report
    from observability import validate_report
    r=report();r['Network']={'Nested':[{1:'value'}]}
    with pytest.raises(ValueError,match='Ключи'):validate_report(r)


def test_webhook_cancel_before_claim(tmp_path,monkeypatch):
    import notification_queue as n,threading
    from cancellation import scope
    from observability import Store
    from test_v6 import report,config
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://hook.example');monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    db=Store(tmp_path/'db');db.put(report(),notification=(n.destination()[2],{}));stop=threading.Event();stop.set()
    cfg=config()
    with scope(stop):result=n.deliver(db,cfg,client_factory=lambda **kw:pytest.fail('network after cancellation'))
    assert result['Pending']==1 and not result['Attempts'] and n.status(db)['Entries'][0]['attempts']==0


def test_telegram_cancel_and_corruption(tmp_path,monkeypatch):
    import threading,telegram_queue as t
    from observability import Store
    from cancellation import scope
    from test_v6 import config,report
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc');monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','123')
    db=Store(tmp_path/'db');ident=db.put(report(),telegram_notice=(t.destination()[2],'message'));stop=threading.Event();stop.set()
    network=lambda **kw:pytest.fail('unexpected network')
    cfg=config()
    with scope(stop):assert t.deliver(db,cfg,client_factory=network)['Attempts']==[]
    with db.connect() as c:c.execute('UPDATE telegram_outbox SET body=? WHERE id=?',('other ID',ident))
    result=t.deliver(db,cfg,client_factory=network)
    assert result['Pending']==1 and result['Attempts'][0]['Status']=='PENDING'


def test_heartbeat_response_utf8(monkeypatch):
    import httpx,agent_health
    from test_v6 import config
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','t'*32)
    cfg={**config(),'CollectorURL':'https://collector.example'}
    def client(**kw):return httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(200,content='{"Agent":"local","Status":"stored"}'.encode('utf-16'))))
    assert agent_health.send(cfg,client_factory=client)['Status']=='ERROR'


def test_audit_oversized_payload(tmp_path):
    from database_tools import audit
    from observability import Store,MAX_REPORT
    from test_v6 import report
    db=Store(tmp_path/'db');ident=db.put(report())
    with db.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',(' '*(MAX_REPORT+1),ident))
    assert audit(db.path)['Examples']==[ident]


def test_junit_strict_acceptance(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'results.xml';p.write_text('<testsuite tests="2" skipped="1"><testcase name="a"/><testcase name="b"><skipped/></testcase></testsuite>')
    assert check(p,['a'],minimum=2)==2
    with pytest.raises(ValueError,match='пропущенные'):check(p,['a'],no_skips=True)
    with pytest.raises(ValueError,match='Недостаточно'):check(p,['a'],minimum=3)

@pytest.mark.parametrize('version',[b'OpenSSL 4.1.1',b'LibreSSL 4.0'])
def test_cms_rejects_wrong_openssl(tmp_path,monkeypatch,version):
    import hashlib,shutil,subprocess
    from types import SimpleNamespace
    from root_anchors import load_cms
    p=tmp_path/'input';p.write_bytes(b'test');pin=hashlib.sha256(b'test').hexdigest()
    monkeypatch.setattr(shutil,'which',lambda _: 'openssl')
    def execute(args,**kwargs):
        assert args==['openssl','version']
        return SimpleNamespace(returncode=0,stdout=version)
    monkeypatch.setattr(subprocess,'run',execute)
    with pytest.raises(ValueError,match='OpenSSL 3'):load_cms(p,p,p,pin)

def test_strict_json_cancel_before_parse_and_read(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    from strict_json import loads,read_file
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):loads('{}')
    with scope(stop),pytest.raises(Cancelled):read_file(tmp_path/'missing')


def test_strict_json_rejects_invalid_read_limits(tmp_path):
    from strict_json import read_file
    for limit in (-2,0,True,1.5):
        with pytest.raises(ValueError,match='лимит'):read_file(tmp_path/'missing',limit)

@pytest.mark.parametrize('operation',['inspect','audit'])
def test_database_read_cancel_before_open(tmp_path,operation):
    import threading,database_tools
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        getattr(database_tools,operation)(tmp_path/'missing')

@pytest.mark.parametrize('domain',['','example\n.com','example .com'])
def test_local_report_rejects_invalid_domain(tmp_path,domain):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');r=report();r['Summary']['Domain']=domain
    with pytest.raises(ValueError,match='домен'):store.put(r)
    assert not store.list()

def test_strict_json_bounds_pending_nodes_before_expansion(monkeypatch):
    import strict_json
    class Wide(list):
        def __len__(self):return 250001
        def __iter__(self):pytest.fail('oversized children expanded')
    monkeypatch.setattr(strict_json.json,'loads',lambda *a,**kw:Wide())
    with pytest.raises(ValueError,match='сложный'):strict_json.loads('[]')

def test_strict_json_cancel_during_object_pairs(monkeypatch):
    import strict_json,threading
    from cancellation import scope,Cancelled
    stop=threading.Event()
    def parse(raw,**kw):
        def items():
            for i in range(300):
                if i==1:stop.set()
                if i==299:pytest.fail('object parsing continued after cancellation')
                yield str(i),i
        return kw['object_pairs_hook'](items())
    monkeypatch.setattr(strict_json.json,'loads',parse)
    with scope(stop),pytest.raises(Cancelled):strict_json.loads('{}')

@pytest.mark.parametrize('now',[False,0,'2026-01-01'])
def test_heartbeat_inventory_rejects_invalid_now(now):
    from agent_health import inventory
    class NoStore:
        def connect(self):pytest.fail('invalid timestamp reached SQLite')
    with pytest.raises(ValueError,match='время'):inventory(NoStore(),now=now)

def test_heartbeat_record_cancel_before_open():
    import threading
    from cancellation import scope,Cancelled
    from agent_health import record
    class NoStore:
        def connect(self):pytest.fail('heartbeat opened SQLite after cancellation')
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):record(NoStore(),'pc')

@pytest.mark.parametrize('url',['https://@hook.example','https://hook.example:0','https://hook.example:99999','https://hook.example/\npath','https://hook.example/#'])
def test_webhook_rejects_ambiguous_destination(monkeypatch,url):
    from notification_queue import destination
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL',url)
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    with pytest.raises(ValueError):destination()

def test_webhook_cancel_after_payload_validation(tmp_path,monkeypatch):
    import notification_queue as n,strict_json,threading
    from observability import Store
    from cancellation import scope
    from test_v6 import report,config
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://hook.example')
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    cfg=config();store=Store(tmp_path/'db');store.put(report(),notification=(n.destination()[2],{}))
    stop=threading.Event();original=strict_json.loads
    def parsed(raw):
        result=original(raw);stop.set();return result
    monkeypatch.setattr(strict_json,'loads',parsed)
    with scope(stop):
        result=n.deliver(store,cfg,client_factory=lambda **kw:pytest.fail('network after cancellation'))
    assert result['Pending']==1 and result['Attempts'][0]['Status']=='PENDING'

def test_telegram_ack_cancel_during_stream():
    import threading,time,telegram_queue
    from cancellation import scope,Cancelled
    stop=threading.Event()
    class Response:
        headers={}
        def iter_bytes(self,chunk_size):
            yield b'{'
            stop.set()
            yield b'"ok":true'
            pytest.fail('continued reading after cancellation')
    with scope(stop),pytest.raises(Cancelled):
        telegram_queue.read_response(Response(),time.monotonic()+10)

def test_telegram_cancel_after_queue_claim(tmp_path,monkeypatch):
    import threading,telegram_queue as t
    from contextlib import contextmanager
    from observability import Store
    from cancellation import scope
    from test_v6 import report,config
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc')
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','123')
    cfg=config();store=Store(tmp_path/'db');store.put(report(),telegram_notice=(t.destination()[2],'message'))
    stop=threading.Event();original=store.connect;calls=[]
    @contextmanager
    def connect():
        calls.append(1)
        with original() as c:yield c
        if len(calls)==2:stop.set()
    monkeypatch.setattr(store,'connect',connect)
    with scope(stop):
        result=t.deliver(store,cfg,client_factory=lambda **kw:pytest.fail('network after cancellation'))
    assert result['Pending']==1 and result['Attempts'][0]['Status']=='PENDING'

@pytest.mark.parametrize('url',['https://@collector.example','https://collector.example:0','https://collector.example/?','https://collector.example/#','https://collector.example/\x7f'])
def test_collector_rejects_ambiguous_destination(url):
    from observability import collector_address
    with pytest.raises(ValueError):collector_address(url)

@pytest.mark.parametrize('encoding',['utf-8','utf-16'])
def test_collector_ack_requires_utf8(monkeypatch,encoding):
    import json,uuid,httpx,observability
    from test_v6 import config,report
    ident=str(uuid.uuid4());cfg={**config(),'CollectorURL':'https://collector.example'}
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','t'*32)
    factory=httpx.Client
    data=json.dumps({'id':ident,'status':'stored'}).encode(encoding)
    monkeypatch.setattr(observability.httpx,'Client',lambda **kw:factory(transport=httpx.MockTransport(lambda r:httpx.Response(200,content=data)),**kw))
    if encoding=='utf-8':
        observability.agent_send(cfg,report(),ident,require_ack=True)
    else:
        with pytest.raises(ValueError):observability.agent_send(cfg,report(),ident,require_ack=True)

@pytest.mark.parametrize('corruption',['oversize','index'])
def test_collector_outbox_rejects_corrupt_report(tmp_path,monkeypatch,corruption):
    import observability
    from test_v6 import report,config
    cfg={**config(),'CollectorURL':'https://collector.example'}
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','t'*32)
    store=observability.Store(tmp_path/'db');ident=store.put(report(),agent=cfg['AgentName'],collector=cfg['CollectorURL'])
    with store.connect() as c:
        if corruption=='oversize':c.execute('UPDATE runs SET payload=? WHERE id=?',(' '*(observability.MAX_REPORT+1),ident))
        else:c.execute('UPDATE runs SET successful=0 WHERE id=?',(ident,))
    monkeypatch.setattr(observability,'agent_send',lambda *a,**kw:pytest.fail('corrupt report sent'))
    result=store.deliver(cfg)
    assert result['Pending']==1 and result['Attempts'][0]['Status']=='PENDING'

@pytest.mark.parametrize('explicit',[False,True])
def test_collector_outbox_cancel_keeps_attempt_count(tmp_path,monkeypatch,explicit):
    import threading,observability
    from cancellation import scope
    from test_v6 import config,report
    cfg={**config(),'CollectorURL':'https://collector.example'}
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','t'*32)
    store=observability.Store(tmp_path/'db');store.put(report(),agent=cfg['AgentName'],collector=cfg['CollectorURL'])
    monkeypatch.setattr(observability,'agent_send',lambda *a,**kw:pytest.fail('network after cancellation'))
    stop=threading.Event();stop.set()
    with scope(None if explicit else stop):
        result=store.deliver(cfg,stop=stop if explicit else None)
    assert result=={'Attempts':[],'Pending':1} and store.pending()['Entries'][0]['attempts']==0

def test_agent_send_cancel_before_http(monkeypatch):
    import threading,observability
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    monkeypatch.setattr(observability.httpx,'Client',lambda **kw:pytest.fail('network after cancellation'))
    with scope(stop),pytest.raises(Cancelled):observability.agent_send({},None,'unused')

def test_metrics_excludes_corrupt_label_names(tmp_path):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report(),'bad');store.put(report(),'good')
    with store.connect() as c:c.execute('UPDATE runs SET agent=? WHERE id=?',('broken"\nforged_metric 1',ident))
    result=store.metrics()
    assert 'forged_metric' not in result and 'agent="good"' in result

@pytest.mark.parametrize('value',['broken\nforged_metric 1',-1])
def test_metrics_marks_corrupt_counts_unknown(tmp_path,value):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET queries=? WHERE id=?',(value,ident))
    metrics=store.metrics()
    assert 'dns_checker_last_queries NaN\n' in metrics
    assert 'dns_checker_profile_queries{agent="local",profile="default"} NaN\n' in metrics
    assert 'forged_metric' not in metrics

def test_store_put_rolls_back_on_cancel_before_commit(tmp_path,monkeypatch):
    import threading,incidents
    from observability import Store
    from cancellation import scope,Cancelled
    from test_v6 import report
    store=Store(tmp_path/'db');stop=threading.Event();original=incidents.insert
    def interrupted(*args):
        original(*args);stop.set()
    monkeypatch.setattr(incidents,'insert',interrupted)
    with scope(stop),pytest.raises(Cancelled):store.put(report(status='TIMEOUT'))
    assert store.list()==[] and store.incidents()==[]

@pytest.mark.parametrize('column',['agent','profile'])
def test_database_audit_rejects_corrupt_identity(tmp_path,column):
    from database_tools import audit
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET '+column+'=? WHERE id=?',('bad\nname',ident))
    result=audit(store.path)
    assert result['Status']=='INCONSISTENT' and result['Examples']==[ident]

def test_database_audit_tied_timestamps_are_deterministic(tmp_path):
    from database_tools import audit
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db')
    a=store.put(report(),run_id='00000000-0000-4000-8000-000000000001')
    b=store.put(report(),run_id='00000000-0000-4000-8000-000000000002')
    with store.connect() as c:
        c.execute('UPDATE runs SET received=?,successful=0',('2026-01-01T00:00:00+00:00',))
    result=audit(store.path,limit=1)
    assert result['Truncated'] and result['Examples']==[b] and a!=b

@pytest.mark.parametrize('interface',['eth\n0','x'*257])
def test_collector_rejects_corrupt_interface_metadata(interface):
    from collector_validation import validate
    from test_v6 import report
    r=report();r['Network']={'Interface':interface}
    with pytest.raises(ValueError,match='интерфейс'):validate(r)
    r['Network']['Interface']='Local Area Connection'
    assert validate(r)==r

def test_collector_validation_cancel_before_processing(monkeypatch):
    import threading,observability
    from cancellation import scope,Cancelled
    from collector_validation import validate
    stop=threading.Event();stop.set()
    monkeypatch.setattr(observability,'validate_report',lambda r:pytest.fail('validation after cancellation'))
    with scope(stop),pytest.raises(Cancelled):validate({})


def test_collector_validation_cancel_during_ip_processing(monkeypatch):
    import threading,collector_validation
    from cancellation import scope,Cancelled
    from test_v6 import report
    stop=threading.Event();original=collector_validation.ipaddress.ip_address
    def checked(value):
        result=original(value);stop.set();return result
    monkeypatch.setattr(collector_validation.ipaddress,'ip_address',checked)
    with scope(stop),pytest.raises(Cancelled):collector_validation.validate(report())

@pytest.mark.parametrize('operation',['validate','get','latest'])
def test_history_read_cancel_before_work(tmp_path,monkeypatch,operation):
    import threading,observability
    from cancellation import scope,Cancelled
    from test_v6 import report
    store=observability.Store(tmp_path/'db');stop=threading.Event();stop.set()
    monkeypatch.setattr(store,'connect',lambda:pytest.fail('SQLite accessed after cancellation'))
    with scope(stop),pytest.raises(Cancelled):
        if operation=='validate':observability.validate_report(report())
        elif operation=='get':store.get('missing')
        else:store.latest('local','default','example.com')


@pytest.mark.parametrize('value',[object(),chr(0xd800)])
def test_report_rejects_unserializable_values(value):
    from observability import validate_report
    from test_v6 import report
    r=report();r['Extra']=value
    with pytest.raises(ValueError):validate_report(r)


@pytest.mark.parametrize('column,value',[('successful',0),('domain','other.example')])
def test_uuid_replay_rejects_corrupt_index(tmp_path,column,value):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET '+column+'=? WHERE id=?',(value,ident))
    with pytest.raises(ValueError,match='повреждённым'):store.put(report(),run_id=ident)


def test_corrupt_baseline_never_creates_confirmed_change(tmp_path):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET successful=0 WHERE id=?',(ident,))
    store.put(report('192.0.2.2'))
    assert not store.incidents()


def test_history_connection_disables_trusted_schema(tmp_path):
    from observability import Store
    with Store(tmp_path/'db').connect() as c:
        assert c.execute('PRAGMA trusted_schema').fetchone()[0]==0
        assert c.execute('PRAGMA foreign_keys').fetchone()[0]==1

@pytest.mark.parametrize('include',[False,True])
def test_history_export_metadata_or_payload(tmp_path,include):
    import json
    from observability import Store
    from database_tools import export_history
    from test_v6 import report
    store=Store(tmp_path/'db');store.put(report(),'pc');store.put(report(),'other')
    output=tmp_path/'history.jsonl'
    result=export_history(store.path,output,agent='pc',include_payload=include)
    rows=[json.loads(line) for line in output.read_text(encoding='utf-8').splitlines()]
    assert result['Count']==1 and rows[0]['Schema']==1 and rows[1]['agent']=='pc'
    assert ('Report' in rows[1])==include and rows[-1]=={'Kind':'End','Count':1,'Truncated':False}


def test_history_export_limit_and_order(tmp_path):
    import json
    from observability import Store
    from database_tools import export_history
    from test_v6 import report
    store=Store(tmp_path/'db');store.put(report());ident=store.put(report())
    p=tmp_path/'out'
    result=export_history(store.path,p,limit=1)
    assert result['Truncated'] and json.loads(p.read_text(encoding='utf-8').splitlines()[1])['id']==ident


@pytest.mark.parametrize('kw',[{'limit':True},{'include_payload':1},{'domain':'bad name'}])
def test_history_export_rejects_invalid_options(tmp_path,kw):
    from database_tools import export_history
    p=tmp_path/'out'
    with pytest.raises(ValueError):export_history(tmp_path/'missing',p,**kw)
    assert not p.exists()


def test_history_export_never_overwrites(tmp_path):
    from observability import Store
    from database_tools import export_history
    store=Store(tmp_path/'db');p=tmp_path/'out';p.write_text('keep',encoding='utf-8')
    with pytest.raises(FileExistsError):export_history(store.path,p)
    assert p.read_text(encoding='utf-8')=='keep'


def test_history_export_budget_cleanup(tmp_path,monkeypatch):
    from observability import Store
    import database_tools
    store=Store(tmp_path/'db');p=tmp_path/'out'
    monkeypatch.setattr(database_tools,'MAX_EXPORT_BYTES',1)
    with pytest.raises(ValueError,match='бюджет'):database_tools.export_history(store.path,p)
    assert not p.exists() and not list(tmp_path.glob('.dns-checker-export-*'))


def test_history_export_corrupt_payload_cleanup(tmp_path):
    from observability import Store
    from database_tools import export_history
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report());p=tmp_path/'out'
    with store.connect() as c:c.execute('UPDATE runs SET successful=0 WHERE id=?',(ident,))
    with pytest.raises(ValueError):export_history(store.path,p,include_payload=True)
    assert not p.exists() and not list(tmp_path.glob('.dns-checker-export-*'))


def test_history_export_cancel_before_source(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    from database_tools import export_history
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):export_history(tmp_path/'missing',tmp_path/'out')


@pytest.mark.parametrize('encoding',['utf-16','utf-16-le','utf-32'])
def test_strict_json_bytes_refuses_other_encodings(encoding):
    from strict_json import loads
    with pytest.raises(ValueError):loads('{"a":1}'.encode(encoding))


def test_strict_json_utf8_bytes_bom_allowed():
    from strict_json import loads
    assert loads(b'\xef\xbb\xbf{"a":1}')=={'a':1}


@pytest.mark.parametrize('raw',[None,True,123,{}])
def test_strict_json_rejects_nontext_input(raw):
    from strict_json import loads
    with pytest.raises(ValueError,match='UTF-8'):loads(raw)


def test_strict_json_limits_bytes_before_decode(monkeypatch):
    import strict_json
    monkeypatch.setattr(strict_json,'MAX_JSON_BYTES',2)
    with pytest.raises(ValueError,match='большой'):strict_json.loads(b'\xff\xff\xff')


def test_strict_json_local_directory_not_a_document(tmp_path):
    from strict_json import read_file
    with pytest.raises(ValueError,match='обычный файл'):read_file(tmp_path)
