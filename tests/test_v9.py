"""Регрессии эксплуатации: отмена, расписание, интерфейс и история событий."""
import copy
import json
import subprocess
import sys
import threading
import uuid
import pytest
from fastapi.testclient import TestClient
import check_dns as d
from test_v6 import config, report


def test_task_lifecycle():
    from task_manager import TaskManager
    manager=TaskManager();entered=threading.Event();released=threading.Event()
    def target():entered.set();released.wait(3)
    manager.start('Проверка',target)
    try:
        assert entered.wait(2) and manager.snapshot()['State']=='RUNNING'
        with pytest.raises(RuntimeError):manager.start('Дубль',lambda:None)
        manager.cancel();assert manager.snapshot()['State']=='STOPPING'
    finally:released.set();manager.thread.join(3)
    assert manager.snapshot()['State']=='CANCELLED'
    manager.start('Ошибка',lambda:(_ for _ in ()).throw(ValueError('секрет')));manager.thread.join(3)
    assert manager.snapshot()['State']=='ERROR' and manager.snapshot()['Error']=='ValueError'


def test_cancel_bounded_queue():
    import cancellation
    stop=threading.Event();seen=[]
    def work(x):
        assert cancellation.current.get() is stop
        seen.append(x);stop.set();return x
    with cancellation.scope(stop),pytest.raises(cancellation.Cancelled):
        d.parallel([(n,) for n in range(100)],work,1,lambda *_:None)
    assert seen==[0]


def test_cancel_no_report(tmp_path,monkeypatch):
    c=config('--no-save');c['NoSave']=False;c['OutputDir']=str(tmp_path/'reports')
    stop=threading.Event();stop.set();reports=[]
    code,old=d.scan(c,d.select_resolvers(c),[{'sentinel':True}],emit=lambda _:None,on_report=reports.append,stop=stop)
    assert code==130 and old==[{'sentinel':True}] and not reports and not (tmp_path/'reports').exists()


def test_batch_cancel_and_schedule(tmp_path,monkeypatch):
    import tools_cli,scheduler,observability,cancellation
    stop=threading.Event();stop.set();c=config();store=observability.Store(tmp_path/'db')
    assert tools_cli.batch(c,d,['example.com'],stop)=={'Domains':[],'Cancelled':True,'Note':'Только DNS. Без записи в историю, ICMP, агента и уведомлений.'}
    job={'name':'test','domain':'example.com','group':'Custom','type':'A','transport':'Auto'}
    with pytest.raises(cancellation.Cancelled):scheduler.execute_dns(c,d,job,store,stop)
    assert store.list()==[]


def test_schedule_atomic_and_lock(tmp_path):
    import scheduler
    path=tmp_path/'schedule.json';jobs=[{'name':'a','domain':'Example.COM','interval':30}]
    assert scheduler.save(path,jobs,d)==scheduler.load(path,d)
    original=path.read_bytes()
    with pytest.raises(ValueError):scheduler.save(path,[{'name':'a','interval':30}],d)
    assert path.read_bytes()==original
    code='import scheduler,sys\ntry:\n with scheduler.exclusive(sys.argv[1]): pass\nexcept ValueError:sys.exit(7)'
    with scheduler.exclusive(path):
        assert subprocess.run([sys.executable,'-c',code,str(path)],cwd=d.ROOT,timeout=10).returncode==7
    assert subprocess.run([sys.executable,'-c',code,str(path)],cwd=d.ROOT,timeout=10).returncode==0


def test_incident_events_and_idempotence(tmp_path):
    from observability import Store
    store=Store(tmp_path/'db');store.put(report(),agent='pc')
    bad=report(status='TIMEOUT');uid=str(uuid.uuid4());store.put(bad,'pc',run_id=uid);store.put(bad,'pc',run_id=uid);store.put(bad,'pc')
    store.put(report(),'pc');store.put(report('192.0.2.2'),'pc');store.put(bad,'router')
    kinds=[x['kind'] for x in store.incidents(agent='pc')]
    assert sorted(kinds)==['DNS_IP_CHANGED','DNS_NO_POSITIVE','DNS_POSITIVE_RETURNED']
    assert len(store.incidents(agent='router'))==1
    assert len(store.incidents())==4


def test_incident_different_interface():
    from incidents import events
    a=report();b=report('192.0.2.2');a['Network']={'Interface':'eth0'};b['Network']={'Interface':'vpn'}
    assert events(a,b)==[]


def test_web_refresh_and_auth(tmp_path):
    from web_dashboard import create_app
    from observability import Store
    path=tmp_path/'db';Store(path).put(report(status='TIMEOUT'))
    c=TestClient(create_app(path,'a'*32));auth=('checker','a'*32)
    assert c.get('/api/v1/incidents').status_code==401
    assert c.get('/api/v1/incidents',auth=auth).json()[0]['kind']=='DNS_NO_POSITIVE'
    assert c.get('/incidents',auth=auth).status_code==200
    assert c.get('/?refresh=99',auth=auth).status_code==400
    response=c.get('/',params={'refresh':15,'agent':'"><script>alert(1)</script>'},auth=auth)
    assert response.status_code==200 and 'http-equiv="refresh"' in response.text and '%3Cscript%3E' in response.text
    assert '<script>alert(1)</script>' not in response.text and 'no-store' in response.headers['cache-control']
    assert 'http-equiv="refresh"' not in c.get('/',auth=auth).text


def test_network_route_parsers():
    import local_network as net
    assert net.gateways_linux('[{"dst":"default","gateway":"192.168.1.1","dev":"eth0","metric":100}]',4)[0]['Gateway']=='192.168.1.1'
    assert net.gateways_windows('{"DestinationPrefix":"::/0","NextHop":"fe80::1%4","InterfaceAlias":"VPN","RouteMetric":4}')[0]['Gateway']=='fe80::1'
    assert net.gateways_macos('gateway: 192.168.1.1\ninterface: en0',4)[0]['Interface']=='en0'


def test_catalog_audit_default_and_probe(monkeypatch):
    from catalog_audit import audit
    c=config();c['Resolvers']=[{'Name':'Local','DNS':'127.0.0.1','Group':'Custom'},{'Name':'Disabled','DNS':'127.0.0.2','Group':'Custom','Enabled':False}]
    calls=[]
    def query(cfg,r,k,t):calls.append((cfg['Domain'],r['DNS'],t));return {'Status':'OK'}
    monkeypatch.setattr(d,'query',query)
    assert audit(c,d)['ProbeStatus']=='NOT_RUN' and not calls
    assert audit(c,d,True)['ProbeStatus']=='COMPLETED' and calls==[('example.com','127.0.0.1','Auto')]


def test_lab_result_persists_and_task_panel():
    from dashboard import Dashboard
    ui=Dashboard(config(),d);ui.start_lab('Тест',lambda:['строка']);ui.tasks.thread.join(3)
    assert ui.tasks.snapshot()['State']=='FINISHED'
    ui.edit('task_status');assert 'FINISHED' in ui.workspace_text()
    ui.edit('lab_result');assert 'строка' in ui.workspace_text()

def test_cancel_idle_or_finished_does_not_set_stop():
    from task_manager import TaskManager
    manager=TaskManager()
    manager.cancel()
    assert not manager.stop.is_set() and manager.snapshot()['State']=='IDLE'
    manager.start('Done',lambda:None)
    manager.thread.join(3)
    assert not manager.active() and manager.snapshot()['State']=='FINISHED'
    manager.cancel()
    assert not manager.stop.is_set() and manager.snapshot()['State']=='FINISHED'

def test_dns_exchange_cancel_after_response(monkeypatch):
    import dns.message,dns.query
    from cancellation import scope,Cancelled
    stop=threading.Event()
    q=dns.message.make_query('example.com','A')
    def respond(*args,**kwargs):
        stop.set()
        return dns.message.make_response(q)
    monkeypatch.setattr(dns.query,'udp',respond)
    with scope(stop),pytest.raises(Cancelled):
        d.exchange(d.load_dns(),q,{'DNS':'127.0.0.1'},'UDP',1,config())


def test_dns_query_propagates_cancel(monkeypatch):
    from cancellation import scope,Cancelled
    stop=threading.Event()
    c=config();r=d.select_resolvers(c)[0]
    def exchange(*args):
        stop.set()
        raise Cancelled('stop')
    monkeypatch.setattr(d,'exchange',exchange)
    with scope(stop),pytest.raises(Cancelled):d.query(c,r,'A','UDP')

def test_watch_stops_on_cancelled_scan(monkeypatch):
    calls=[]
    monkeypatch.setattr(d,'scan',lambda *a:(calls.append(1) or 130,[]))
    monkeypatch.setattr(d.time,'sleep',lambda *_:pytest.fail('sleep after cancellation'))
    c=config('--watch')
    assert d.run(c,d.select_resolvers(c))==130 and calls==[1]


def test_watch_wait_is_interruptible(monkeypatch):
    from cancellation import scope
    class Stop:
        def is_set(self):return False
        def wait(self,delay):
            assert delay==60
            return True
    calls=[]
    monkeypatch.setattr(d,'scan',lambda *a:(calls.append(1) or 0,[]))
    monkeypatch.setattr(d.time,'sleep',lambda *_:pytest.fail('uninterruptible sleep'))
    c=config('--watch','--watch-interval','60')
    with scope(Stop()):
        assert d.run(c,d.select_resolvers(c))==130
    assert calls==[1]

@pytest.mark.parametrize('field',['agent','profile','domain'])
def test_dashboard_literal_filter_and_strict_history_api(tmp_path,field):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    value='bad"><script>alert(1)</script>'
    with TestClient(create_app(tmp_path/'db')) as c:
        page=c.get('/',params={field:value,'refresh':15})
        assert page.status_code==200 and value not in page.text and '%3Cscript%3E' in page.text
        if field!='domain':assert c.get('/api/v1/history',params={field:value}).status_code==400


@pytest.mark.parametrize('stamp',['2026-01-01T00:00:00Z','2026-01-01 00:00:00+00:00','2026-01-01T03:00:00+03:00'])
def test_history_cursor_rejects_noncanonical_time(stamp):
    from observability import Store
    with pytest.raises(ValueError,match='курсор'):Store.history_cursor(stamp,'00000000-0000-4000-8000-000000000001')


def test_history_cursor_excludes_newer_insertions(tmp_path):
    from observability import Store
    from test_v6 import report
    store=Store(tmp_path/'db');a=store.put(report());b=store.put(report())
    first=store.history_page(1);c=store.put(report())
    second=store.history_page(1,**first['NextCursor'])
    assert first['Rows'][0]['id']==b and second['Rows'][0]['id']==a and c!=a and not second['HasMore']


@pytest.mark.parametrize('field,value',[('agent','x'*65),('profile','bad\nname')])
def test_dashboard_still_rejects_unbounded_or_control_filters(tmp_path,field,value):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    with TestClient(create_app(tmp_path/'db')) as c:
        assert c.get('/',params={field:value}).status_code==400
