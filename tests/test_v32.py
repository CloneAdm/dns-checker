"""Регрессии 31.1–32.0."""
import pytest


def test_history_oversize(tmp_path):
    from observability import Store,MAX_REPORT
    from test_v6 import report
    db=Store(tmp_path/'db');r=report();ident=db.put(r)
    with db.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',(' '*(MAX_REPORT+1),ident))
    with pytest.raises(ValueError):db.get(ident)
    with pytest.raises(ValueError):db.latest('local','default',r['Summary']['Domain'])
    with pytest.raises(ValueError,match='UUID'):db.put(r,run_id=ident)
    assert db.get(db.put(r))==r


def test_heartbeat_cancel(monkeypatch):
    import threading,httpx,agent_health
    from cancellation import scope,Cancelled
    from test_v6 import config
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):agent_health.send({},client_factory=lambda **kw:pytest.fail('network'))
    stop.clear();monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','t'*32)
    def response(request):
        stop.set();return httpx.Response(200,json={'Agent':'local','Status':'stored'})
    with scope(stop),pytest.raises(Cancelled):agent_health.send({**config(),'CollectorURL':'https://collector.example'},client_factory=lambda **kw:httpx.Client(transport=httpx.MockTransport(response)))


def test_ddr_cancel(monkeypatch):
    import threading,ddr,dns.message
    from types import SimpleNamespace
    from cancellation import scope,Cancelled
    stop=threading.Event()
    def exchange(module,q,*args):
        stop.set();return dns.message.make_response(q),None,None
    engine=SimpleNamespace(exchange=exchange,load_dns=lambda:None)
    with scope(stop),pytest.raises(Cancelled):ddr.probe({'DnsTimeoutSeconds':1},engine,'127.0.0.1')
    monkeypatch.setattr('socket.create_connection',lambda *a,**kw:pytest.fail('network'))
    with scope(stop),pytest.raises(Cancelled):ddr.verify_tls({},'127.0.0.1','example.com')


def test_ddr_http_cancel():
    import threading
    from ddr_http import post
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):post(None,'example.com',443,'/dns-query',b'0'*12,1)


def test_anchor_review_cancel(tmp_path):
    import threading
    from anchor_update import review
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):review(tmp_path/'missing.zip',None,None)


def test_rotate_cancel(tmp_path,monkeypatch):
    import threading,backup_policy as b
    from observability import Store
    from cancellation import scope,Cancelled
    source=Store(tmp_path/'db').path;directory=tmp_path/'copies';b.rotate(source,directory,keep=1)
    stop=threading.Event();original=b.inspect
    def inspect(path):
        result=original(path);stop.set();return result
    monkeypatch.setattr(b,'inspect',inspect)
    with scope(stop),pytest.raises(Cancelled):b.rotate(source,directory,keep=1)
    assert len(list(directory.glob('*.sqlite3')))==2


def test_snapshot_cancel(tmp_path,monkeypatch):
    import threading,network_snapshot as n,local_network
    from cancellation import scope,Cancelled
    stop=threading.Event()
    monkeypatch.setattr(local_network,'inventory',lambda:{'Status':'OK','Interfaces':[],'DefaultRoutes':[],'SystemDNS':[]})
    original=n.load
    def load(path):
        result=original(path);stop.set();return result
    monkeypatch.setattr(n,'load',load)
    with scope(stop),pytest.raises(Cancelled):n.capture(tmp_path/'snapshot.json')
    assert not list(tmp_path.iterdir())


def test_support_pack_numeric_and_cancel(tmp_path,monkeypatch):
    import threading,support_pack as p,os
    from test_v6 import report
    from cancellation import scope,Cancelled
    r=report();r['Queries'][0]['DNS_ms']=10**400
    assert all(x['MedianMs'] is None for x in p.summarize(r)['Transports'].values())
    stop=threading.Event();original=os.fsync
    def sync(fd):original(fd);stop.set()
    monkeypatch.setattr(os,'fsync',sync)
    with scope(stop),pytest.raises(Cancelled):p.create(tmp_path/'support.zip',r)
    assert not list(tmp_path.iterdir())


def test_zip_reserved_flags(tmp_path):
    import zipfile,struct
    from release_verify import check_headers
    p=tmp_path/'test.zip'
    with zipfile.ZipFile(p,'w') as z:z.writestr('a','x')
    with zipfile.ZipFile(p) as z:item=z.infolist()[0]
    raw=bytearray(p.read_bytes());check_headers(raw,item)
    item.flag_bits|=64;struct.pack_into('<H',raw,item.header_offset+6,item.flag_bits)
    with pytest.raises(ValueError,match='флаги'):check_headers(raw,item)


def test_junit_minimum_passed(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'results.xml';p.write_text('<testsuite tests="2" skipped="1"><testcase name="a"/><testcase name="b"><skipped/></testcase></testsuite>')
    assert check(p,['a'],minimum_passed=1)==2
    with pytest.raises(ValueError,match='успешных'):check(p,['a'],minimum_passed=2)

def test_backup_run_propagates_explicit_stop(monkeypatch):
    import backup_policy as b,threading
    from cancellation import current,checkpoint
    stop=threading.Event();seen=[]
    def rotate(*args):
        assert current.get() is stop
        seen.append(args);stop.set();checkpoint()
    monkeypatch.setattr(b,'rotate',rotate)
    result=b.run('source','target',stop=stop)
    assert result=={'Completed':0,'Cancelled':True,'Last':None}
    assert len(seen)==1

def test_ddr_http_send_consumes_deadline(monkeypatch):
    import ddr_http
    from types import SimpleNamespace
    clock=[0.0]
    monkeypatch.setattr(ddr_http,'time',SimpleNamespace(monotonic=lambda:clock[0]))
    class Conn:
        def settimeout(self,timeout):assert timeout>0
        def sendall(self,data):clock[0]=2.0
        def recv(self,n):pytest.fail('read after deadline')
    with pytest.raises(TimeoutError):
        ddr_http.post(Conn(),'example.com',443,'/dns-query',b'0'*12,1)

@pytest.mark.parametrize('during',[False,True])
def test_ddr_doq_cancel_propagates(monkeypatch,during):
    import threading,ddr_quic
    from cancellation import scope,checkpoint,Cancelled
    stop=threading.Event()
    async def exchange(*args):
        assert during
        stop.set();checkpoint()
    monkeypatch.setattr(ddr_quic,'exchange',exchange)
    if not during:stop.set()
    with scope(stop),pytest.raises(Cancelled):
        ddr_quic.probe({'DnsTimeoutSeconds':1},'127.0.0.1','localhost',853,None)

def test_tcp_exact_rejects_late_final_chunk(monkeypatch):
    import leak_tcp
    from types import SimpleNamespace
    clock=[0.0]
    monkeypatch.setattr(leak_tcp,'time',SimpleNamespace(monotonic=lambda:clock[0]))
    class Conn:
        def settimeout(self,t):assert t==1
        def recv(self,n):clock[0]=2;return b'x'*n
    with pytest.raises(TimeoutError):leak_tcp.read_exact(Conn(),2,1)


def test_tcp_exact_cancel_before_read():
    import threading,leak_tcp
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):leak_tcp.read_exact(None,2,1)

@pytest.mark.parametrize('tcp',[False,True])
def test_leak_observer_inherited_stop_before_bind(monkeypatch,tcp):
    import threading,leak_tcp,leak_lab
    from cancellation import scope
    stop=threading.Event();stop.set()
    module=leak_tcp if tcp else leak_lab
    monkeypatch.setattr(module.socket,'socket',lambda *a:pytest.fail('socket opened after cancellation'))
    with scope(stop):
        result=module.observe('probe.example.com','ab'*16)
    assert result['Cancelled'] and result['Observations']==[]

@pytest.mark.parametrize('initial',[False,True])
def test_inventory_cancel_stops_system_commands(initial):
    import threading,local_network
    from types import SimpleNamespace
    from cancellation import scope,Cancelled
    stop=threading.Event();calls=[]
    if initial:stop.set()
    def runner(args,**kwargs):
        calls.append(args);stop.set()
        return SimpleNamespace(stdout='[]')
    with scope(stop),pytest.raises(Cancelled):local_network.inventory('Linux',runner)
    assert len(calls)==(0 if initial else 1)

@pytest.mark.parametrize('stamp',[None,'2026-01-01T00:00:00','bad'])
def test_network_snapshot_rejects_invalid_explicit_timestamp(tmp_path,stamp):
    import json,network_snapshot
    p=tmp_path/'snapshot.json'
    base={'Schema':1,'Network':{'Interfaces':[],'DefaultRoutes':[],'SystemDNS':[]}}
    p.write_text(json.dumps({**base,'CapturedUTC':stamp}),encoding='utf-8')
    with pytest.raises(ValueError,match='время|Время'):network_snapshot.load(p)
    p.write_text(json.dumps({**base,'CapturedUTC':'2026-01-01T00:00:00Z'}),encoding='utf-8')
    assert network_snapshot.load(p)['Schema']==1

def test_network_capture_existing_target_skips_inventory(tmp_path,monkeypatch):
    import network_snapshot,local_network
    p=tmp_path/'existing.json';p.write_text('keep',encoding='utf-8')
    monkeypatch.setattr(local_network,'inventory',lambda:pytest.fail('inventory for existing target'))
    with pytest.raises(FileExistsError):network_snapshot.capture(p)
    assert p.read_text(encoding='utf-8')=='keep'

def test_network_compare_cancel_before_validation():
    import threading,network_snapshot
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):network_snapshot.compare(None,None)


@pytest.mark.parametrize('bad',[None,{},{'Network':[]}])
def test_network_compare_rejects_invalid_envelope(bad):
    import network_snapshot
    with pytest.raises(ValueError,match='снимок'):network_snapshot.compare(bad,bad)

@pytest.mark.parametrize('parser,args',[('gateways_linux',('[{"dst":"default","gateway":"2001:db8::1","dev":"eth0"}]',4)),('gateways_windows',('{"DestinationPrefix":"0.0.0.0/0","NextHop":"::1","InterfaceAlias":"eth0"}',)),('gateways_macos',('gateway: ::1\ninterface: en0',4))])
def test_local_gateway_family_mismatch_rejected(parser,args):
    import local_network
    with pytest.raises(ValueError,match='семейство'):getattr(local_network,parser)(*args)


def test_linux_route_budget_rejected_not_silent():
    import json,local_network
    with pytest.raises(ValueError,match='много'):local_network.gateways_linux(json.dumps([{'dst':'default'}]*129),4)


def test_macos_route_duplicate_field_rejected():
    import local_network
    with pytest.raises(ValueError,match='Неоднозначный'):local_network.gateways_macos('interface: en0\ninterface: en1',4)


def test_local_inventory_survives_interface_failure(monkeypatch):
    import local_network,network_tools,dns.resolver
    monkeypatch.setattr(network_tools,'interfaces',lambda:(_ for _ in ()).throw(OSError('private')))
    monkeypatch.setattr(dns.resolver,'Resolver',lambda:type('R',(),{'nameservers':['192.0.2.1','192.0.2.1','bad']})())
    result=local_network.inventory(system='unsupported')
    assert result['Status']=='PARTIAL' and result['Interfaces']==[] and result['SystemDNS']==['192.0.2.1']
    assert 'private' not in str(result)


def test_network_diff_metric_change():
    import network_snapshot
    def snapshot(metric):
        return {'Network':{'Interfaces':[],'DefaultRoutes':[{'Family':4,'Interface':'eth0','Gateway':'192.0.2.1','Metric':metric}],'SystemDNS':[],'Status':'OK'}}
    result=network_snapshot.compare(snapshot(10),snapshot(20))
    assert result['RouteMetricChanges'][0]['Before']==10 and result['RouteMetricChanges'][0]['After']==20


@pytest.mark.parametrize('table',[True,-1,[]])
def test_network_snapshot_rejects_invalid_route_table(table):
    import network_snapshot
    with pytest.raises(ValueError,match='таблица'):
        network_snapshot.validate_network({'Interfaces':[],'DefaultRoutes':[{'Family':4,'Interface':'eth0','Gateway':None,'Table':table}],'SystemDNS':[]})
