"""Проверки новых инструментов и совместимости старого движка."""
import pytest
import check_dns as d
import tools_cli as tools
from test_v6 import config, report


def test_batch(monkeypatch):
    c=config('--group','Custom','--server','127.0.0.1'); seen=[]
    def query(cfg,r,k,t):
        seen.append(cfg['Domain']);return {'Status':'OK'}
    monkeypatch.setattr(d,'query',query)
    result=tools.batch(c,d,['example.com,example.net','EXAMPLE.COM'])
    assert seen==['example.com','example.net'] and len(result['Domains'])==2
    assert c['Domain']!='example.net'
    with pytest.raises(ValueError):tools.domains(['https://example.com'],d)


def test_quic_no_downgrade(monkeypatch):
    import secure_lab as s
    import dns.message,dns.rrset
    monkeypatch.setattr(s.dns.quic,'have_quic',False)
    c=config(); assert s.quic_probe(c,d,'example.com','A','127.0.0.1','dns.example')['Status']=='UNSUPPORTED'
    monkeypatch.setattr(s.dns.quic,'have_quic',True)
    def exchange(q,address,**kw):
        assert kw['verify'] is True and kw['hostname']=='dns.example' and address=='127.0.0.1'
        r=dns.message.make_response(q);r.answer.append(dns.rrset.from_text('example.com.',60,'IN','A','192.0.2.1'));return r
    monkeypatch.setattr(s.dns.query,'quic',exchange)
    assert s.quic_probe(c,d,'example.com','A','127.0.0.1','dns.example')['Records']=={'192.0.2.1':60}
    with pytest.raises(ValueError):s.quic_probe(c,d,'example.com','A','127.0.0.1','http://dns.example','H3')


def test_dnssec_signed_rrset():
    import dnssec_lab as lab
    import dns.dnssec as sec,dns.name,dns.rrset,dns.message
    pytest.importorskip("cryptography")
    if not sec._have_pyca:pytest.skip("Не установлен backend DNSSEC")
    from cryptography.hazmat.primitives.asymmetric import ec
    import time
    zone=dns.name.from_text('example.com.');key=ec.generate_private_key(ec.SECP256R1());pub=sec.make_dnskey(key.public_key(),'ECDSAP256SHA256',flags=257)
    keys=dns.rrset.from_rdata(zone,60,pub);rr=dns.rrset.from_text(zone,60,'IN','A','192.0.2.1')
    def response(rr):
        q=dns.message.make_query(rr.name,rr.rdtype);r=dns.message.make_response(q)
        sig=sec.sign(rr,key,zone,pub,inception=int(time.time())-60,expiration=int(time.time())+600)
        r.answer.extend([rr,dns.rrset.from_rdata(rr.name,60,sig)]);return r
    ds=sec.make_ds(zone,pub,'SHA256').to_text(); kr=response(keys); ar=response(rr)
    assert lab.validate('example.com',ds,'example.com','A',kr,ar)['Status']=='VALID'
    ar.answer[0]=dns.rrset.from_text(zone,60,'IN','A','192.0.2.2')
    assert lab.validate('example.com',ds,'example.com','A',kr,ar)['Status']=='INVALID_SIGNATURE'
    assert lab.validate('example.com',ds[:-1]+('1' if ds[-1]!='1' else '2'),'example.com','A',kr,ar)['Status']=='DS_MISMATCH'


def test_pmtu_search(monkeypatch):
    import path_mtu as p
    monkeypatch.setattr(p.shutil,'which',lambda x:'/ping')
    monkeypatch.setattr(p.sys,'platform','linux')
    c=config();r=p.search(c,'2001:db8::1',1500,measure=lambda c,ip,n:'OK' if n+48<=1420 else 'FRAGMENTATION')
    assert r['LowerBoundBytes']==1420 and r['FragmentationAtBytes']==1421 and r['Status']=='OBSERVED_BOUNDARY'
    r=p.search(c,'192.0.2.1',1500,measure=lambda c,ip,n:'OK' if n==32 else 'NO_REPLY')
    assert r['Status']=='LOWER_BOUND' and r['FragmentationAtBytes'] is None and len(r['Results'])==2


def test_leak_observation():
    import leak_lab as l,dns.message,dns.flags
    nonce='ab'*16;zone='test.example.com';name=l.challenge(zone,nonce)
    q=dns.message.make_query(name,'A');wire,record=l.reply(q.to_wire(),zone,nonce,('192.0.2.1',53))
    r=dns.message.from_wire(wire);assert q.is_response(r) and r.flags & dns.flags.AA and not r.flags & dns.flags.RA
    assert l.reply(dns.message.make_query('other.example.com','A').to_wire(),zone,nonce,('192.0.2.1',53))==(None,None)
    assert l.assess(zone,nonce,[record],['192.0.2.0/24'])['Status']=='EXPECTED_SOURCES_ONLY'
    assert l.assess(zone,nonce,[record],['198.51.100.0/24'])['Status']=='UNEXPECTED_SOURCE'
    assert l.assess(zone,nonce,[],['192.0.2.0/24'])['Status']=='INCONCLUSIVE'


def test_support_pack_privacy(tmp_path):
    import support_pack as s,zipfile,json,hashlib
    r=report();r['Summary']['Domain']='private.example';r['Network']={'Secret':'SECRET123','PublicIPs':['203.0.113.99']};r['Queries'][0]['Error']='SECRET123';r['Queries'][0]['Provider']='SECRET123'
    path=tmp_path/'support.zip';s.create(path,r)
    with zipfile.ZipFile(path) as z:
        data=z.read('summary.json');assert b'SECRET123' not in data and b'private.example' not in data and b'203.0.113.99' not in data
        assert json.loads(z.read('SHA256.json'))['summary.json']==hashlib.sha256(data).hexdigest()
    with pytest.raises(FileExistsError):s.create(path,r)


def test_agent_matrix(tmp_path):
    import agent_matrix as a,observability as o,copy
    db=o.Store(tmp_path/'db');r=report();domain=r['Summary']['Domain'];r2=copy.deepcopy(r);r2['Queries'][0]['Records']={'192.0.2.99':60}
    db.put(r,'a','vpn');db.put(r2,'b','vpn');db.put(r,'c','direct');db.put(r,'b','other')
    result=a.latest_matrix(db,domain,'vpn');assert len(result['Agents'])==2 and result['Rows'][0]['Status']=='DIFFERENT'
    assert a.latest_matrix(db,domain,'unknown')['Rows']==[]


def test_web_charts_and_matrix(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    import observability as o
    db=o.Store(tmp_path/'db');r=report();db.put(r,'a','vpn');db.put(r,'b','vpn');domain=r['Summary']['Domain']
    client=TestClient(create_app(db.path,'secret'))
    assert client.get('/api/v1/matrix',params={'domain':domain,'profile':'vpn'}).status_code==401
    auth=('checker','secret');page=client.get('/',auth=auth);assert '<svg' in page.text and 'Матрица агентов' in page.text
    page=client.get('/matrix',params={'domain':domain,'profile':'vpn'},auth=auth);assert page.status_code==200 and 'SAME' in page.text


def test_drag_keeps_focus():
    from types import SimpleNamespace
    from prompt_toolkit.layout.mouse_handlers import MouseHandlers
    from prompt_toolkit.mouse_events import MouseEvent,MouseEventType,MouseButton
    from prompt_toolkit.data_structures import Point
    import ui_resize
    mouse=MouseHandlers();calls=[];mouse.set_mouse_handler_for_range(0,100,0,2,lambda event:calls.append(event))
    app=SimpleNamespace(renderer=SimpleNamespace(mouse_handlers=mouse),output=SimpleNamespace(get_size=lambda:SimpleNamespace(columns=100)),invalidate=lambda:None)
    ui=SimpleNamespace(maximized=False,menu_width=43,focus_name='work');drag=[True];ui_resize.attach(app,ui,None,drag)
    def event(kind,x):return MouseEvent(Point(x,0),kind,MouseButton.LEFT,frozenset())
    mouse.mouse_handlers[0][55](event(MouseEventType.MOUSE_MOVE,55));assert ui.menu_width==55 and ui.focus_name=='work' and not calls
    mouse.mouse_handlers[0][60](event(MouseEventType.MOUSE_UP,60));assert ui.menu_width==60 and not drag[0]
    mouse.mouse_handlers[0][65](event(MouseEventType.MOUSE_UP,65));assert len(calls)==1


def test_drag_real_terminal_events():
    import asyncio
    from test_v62 import WideOutput,wait_until,screen_position,mouse
    from test_dashboard import cfg
    from prompt_toolkit.input import create_pipe_input
    from dashboard import Dashboard
    async def scenario():
        ui=Dashboard(cfg(),d);ui.lines=['строка']*100
        with create_pipe_input() as inp:
            app=ui.build(inp,WideOutput()); task=asyncio.create_task(app.run_async())
            try:
                await wait_until(lambda:app.renderer.last_rendered_screen is not None)
                ui.focus_panel('work');pos=screen_position(app,ui.gutter_control);old=ui.menu_width
                mouse(inp,pos,0,x=0,y=2)
                # SGR 32: движение с зажатой левой кнопкой; отпускание в новом окне.
                mouse(inp,pos,32,x=12,y=2)
                await wait_until(lambda:ui.menu_width>old)
                mouse(inp,pos,0,x=12,y=2,release=True)
                assert ui.focus_current()=='work'
                inp.send_text('\x1b[A');await wait_until(lambda:ui.journal.buffer.document.cursor_position_row==98)
            finally:
                if not task.done():app.exit(result='quit')
                await task
    asyncio.run(scenario())


def test_leak_live_udp():
    import socket,threading,leak_lab as l,dns.message,dns.query
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as tmp:
        tmp.bind(('127.0.0.1',0));port=tmp.getsockname()[1]
    nonce='cd'*16;zone='test.example.com';ready=threading.Event();result=[]
    worker=threading.Thread(target=lambda:result.append(l.observe(zone,nonce,'127.0.0.1',port,1,lambda name:ready.set())),daemon=True)
    worker.start();assert ready.wait(2)
    query=dns.message.make_query(l.challenge(zone,nonce),'A');response=dns.query.udp(query,'127.0.0.1',port=port,timeout=1)
    assert query.is_response(response);worker.join(3)
    assert result[0]['Observations'][0]['ResolverIP']=='127.0.0.1'


def test_http3_explicit_transport(monkeypatch):
    import secure_lab as s,dns.message
    monkeypatch.setattr(s.dns.quic,'have_quic',True)
    def https(q,endpoint,**kw):
        assert kw['http_version']==s.dns.query.HTTPVersion.HTTP_3 and kw['verify'] is True and kw['bootstrap_address']=='127.0.0.1'
        return dns.message.make_response(q)
    monkeypatch.setattr(s.dns.query,'https',https)
    assert s.quic_probe(config(),d,'example.com','A','127.0.0.1','https://dns.example/dns-query','H3')['Status']=='NO_RECORDS'


def test_leak_authority_minimization():
    import leak_lab as l,dns.message,dns.rdatatype
    n='ef'*16;zone='test.example.com';q=dns.message.make_query(zone,'NS')
    wire,record=l.reply(q.to_wire(),zone,n,('127.0.0.1',53),'ns.example.com.')
    r=dns.message.from_wire(wire);assert record is None and r.answer[0][0].target.to_text()=='ns.example.com.'
    q=dns.message.make_query(l.challenge(zone,n),'AAAA');wire,record=l.reply(q.to_wire(),zone,n,('127.0.0.1',53),'ns.example.com.')
    assert record['Type']=='AAAA' and dns.message.from_wire(wire).authority[0].rdtype==dns.rdatatype.SOA



def test_pmtu_inherited_stop_before_environment(monkeypatch):
    import threading,path_mtu
    from cancellation import scope
    cfg=config();stop=threading.Event();stop.set()
    monkeypatch.setattr(path_mtu.shutil,'which',lambda *a:pytest.fail('cancelled search accessed environment'))
    with scope(stop):
        r=path_mtu.search(cfg,'192.0.2.1')
    assert r['Status']=='CANCELLED' and r['Results']==[]


def test_pmtu_discards_result_after_cancel(monkeypatch):
    import threading,path_mtu
    monkeypatch.setattr(path_mtu.shutil,'which',lambda *a:'/ping')
    stop=threading.Event()
    def measure(*args):
        stop.set();return 'OK'
    r=path_mtu.search(config(),'192.0.2.1',stop=stop,measure=measure)
    assert r['Status']=='CANCELLED' and r['LowerBoundBytes'] is None and r['Results']==[]


def test_pmtu_cancelled_callback(monkeypatch):
    import path_mtu
    from cancellation import Cancelled
    monkeypatch.setattr(path_mtu.shutil,'which',lambda *a:'/ping')
    def measure(*args):raise Cancelled('stop')
    r=path_mtu.search(config(),'192.0.2.1',measure=measure)
    assert r['Status']=='CANCELLED' and r['Results']==[]


@pytest.mark.parametrize('invalid',[None,{},'UNKNOWN',True])
def test_pmtu_invalid_measurement_not_positive(monkeypatch,invalid):
    import path_mtu
    monkeypatch.setattr(path_mtu.shutil,'which',lambda *a:'/ping')
    r=path_mtu.search(config(),'192.0.2.1',measure=lambda *a:invalid)
    assert r['Status']=='INCONCLUSIVE' and r['Results'][0]['Status']=='ERROR' and r['LowerBoundBytes'] is None
