"""Проверки сетевого слоя, истории и приёма отчётов без внешних сервисов."""
import asyncio
import json
import shutil
import ssl
import subprocess
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
import dns.message
import dns.flags
import dns.rrset
import dns.rcode
import pytest
from fastapi.testclient import TestClient
import check_dns as d
import dns_trace as trace
import network_tools as n
import observability as o
import suite
from web_dashboard import create_app


def config(*args): return d.parse_args(['--config',str(d.ROOT/'config.json'),'--group','Custom','--server','127.0.0.1','--no-ping',*args])[0]


def report(ip='192.0.2.1',status='OK'):
    return {'Summary':{'Domain':'example.com','Queries':1,'Successful':int(status=='OK'),'UniqueIPs':int(status=='OK')},'Queries':[{'DNS':'8.8.8.8','Type':'A','Transport':'UDP','Status':status,'Records':{ip:30} if status=='OK' else {},'DNS_ms':12}], 'UniqueIPs':[]}


def test_nat():
    assert n.nat_assessment('100.64.1.2','8.8.8.8')['Status']=='CGNAT_LIKELY'
    assert n.nat_assessment('192.168.1.2','8.8.8.8')['Status']=='UPSTREAM_NAT_LIKELY'
    assert n.nat_assessment('8.8.8.8','8.8.8.8')['Status']=='PUBLIC_MATCH'
    assert n.nat_assessment('',None)['Status']=='INCONCLUSIVE'
    assert n.nat_assessment('1.1.1.1','8.8.8.8')['Status']=='DIFFERENT'


def test_public_ip_family():
    import httpx
    def fake(t,s,ca):
        return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,text='8.8.8.8' if s=='0.0.0.0' else '2606:4700:4700::1111')))
    with patch.object(n,'client',side_effect=fake): rows=n.public_ips(config())
    assert [r['Status'] for r in rows]==['OK','OK']
    assert rows[1]['Family']==6


def test_interfaces():
    with patch.object(n,'interfaces',return_value=[{'Name':'vpn','Up':True,'Addresses':['10.0.0.2','2001:db8::2']} ]):
        assert n.source_for('vpn',4)=='10.0.0.2'
        assert n.source_for('vpn',6)=='2001:db8::2'
        with pytest.raises(ValueError): n.source_for('missing',4)


def test_dns_binding():
    c=config(); c['Interface']='vpn'; q=dns.message.make_query('example.com.','A')
    with patch.object(n,'source_for',return_value='10.0.0.2'),patch('dns.query.udp',return_value=dns.message.make_response(q)) as m:
        d.exchange(d.load_dns(),q,{'DNS':'8.8.8.8'},'UDP',1,c)
        assert m.call_args.kwargs['source']=='10.0.0.2'
    assert d.ping_ip(c,'8.8.8.8')['Ping']=='UNSUPPORTED'


def test_iterative_trace():
    def exchange(q,addr):
        assert not q.flags&dns.flags.RD
        r=dns.message.make_response(q)
        if addr in trace.ROOTS:
            r.authority.append(dns.rrset.from_text('com.',60,'IN','NS','ns.com.')); r.additional.append(dns.rrset.from_text('ns.com.',60,'IN','A','8.8.8.8'))
        elif addr=='8.8.8.8':
            r.authority.append(dns.rrset.from_text('example.com.',60,'IN','NS','ns.example.com.')); r.additional.append(dns.rrset.from_text('ns.example.com.',60,'IN','A','1.1.1.1'))
        else:
            r.flags|=dns.flags.AA; r.answer.append(dns.rrset.from_text('example.com.',60,'IN','A','192.0.2.5'))
        return r
    r=trace.trace('example.com',exchange=exchange)
    assert r['Status']=='OK' and r['Records']==['192.0.2.5'] and len(r['Steps'])==3
    assert '170.247.170.2' in trace.ROOTS


def test_trace_rejects_unrelated_glue():
    def exchange(q,addr):
        r=dns.message.make_response(q); r.authority.append(dns.rrset.from_text('com.',60,'IN','NS','ns.other.net.')); r.additional.append(dns.rrset.from_text('ns.other.net.',60,'IN','A','127.0.0.1')); return r
    r=trace.trace('example.com',exchange=exchange,max_queries=4)
    assert r['Status']!='OK' and len(r['Steps'])<=4 and all(x['Server']!='127.0.0.1' for x in r['Steps'])


def test_trace_nxdomain_and_budget():
    def exchange(q,a):
        r=dns.message.make_response(q); r.flags|=dns.flags.AA; r.set_rcode(dns.rcode.NXDOMAIN); return r
    assert trace.trace('example.com',exchange=exchange)['Status']=='NXDOMAIN'
    def error(*a): raise TimeoutError('test')
    r=trace.trace('example.com',exchange=error,max_queries=2)
    assert len(r['Steps'])==2 and r['Status']!='OK'


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path=='/' else 404); self.end_headers(); self.wfile.write(b'ok')
    def log_message(self,*a): pass


def test_live_http():
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as s:
        t=threading.Thread(target=s.serve_forever,daemon=True); t.start()
        try:
            assert n.web_check(config(),f'http://127.0.0.1:{s.server_port}/')['HTTPStatus']==200
            assert n.web_check(config(),f'http://127.0.0.1:{s.server_port}/missing')['Status']=='HTTP_ERROR'
        finally: s.shutdown(); t.join(3)


@pytest.mark.skipif(not shutil.which('openssl'),reason='Нужен openssl для локального сертификата')
def test_live_https_tls(tmp_path):
    cert,key=tmp_path/'cert.pem',tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as s:
        s.socket=ctx.wrap_socket(s.socket,server_side=True); t=threading.Thread(target=s.serve_forever,daemon=True); t.start()
        try:
            url=f'https://localhost:{s.server_port}/'; r=n.web_check(config('--tls-ca-file',str(cert)),url)
            assert r['Status']=='OK' and r['TLS']['Status']=='EXPIRING'
            assert n.web_check(config(),url)['TLS']['Status']=='ERROR'
        finally: s.shutdown(); t.join(3)


def test_route_arguments():
    c=config('--route','--route-mode','MTR')
    with patch.object(n.shutil,'which',return_value='/usr/bin/mtr'),patch.object(n.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'{}','')) as run:
        assert n.route_check(c,'8.8.8.8')['Status']=='OK'
        assert '--json' in run.call_args.args[0] and run.call_args.args[0][-1]=='8.8.8.8'
    with patch.object(n.shutil,'which',return_value=None): assert n.route_check(c,'8.8.8.8')['Status']=='UNAVAILABLE'


def test_asn():
    import httpx
    def fake(*a,**kw):
        return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,json={'data':{'asns':[15169],'prefix':'8.8.8.0/24'} if 'network-info' in req.url.path else {'holder':'Google'}})))
    with patch.object(n,'client',side_effect=fake): r=n.asn_lookup(config(),'8.8.8.8')
    assert r['ASNs'][0]['Holder']=='Google'
    assert n.asn_lookup(config(),'127.0.0.1')['Status']=='SKIP'


def test_sqlite_and_profiles(tmp_path):
    db=o.Store(tmp_path/'history.sqlite3'); a=db.put(report(),'pc','direct'); b=db.put(report('192.0.2.2'),'pc','vpn'); assert db.put(report(),'pc','direct',a)==a
    assert len(db.list())==2 and db.latest('pc','direct','example.com')==report()
    assert o.compare_reports(db.get(a),db.get(b))['Changes'][0]['ConfirmedIPChange']
    assert not o.compare_reports(report(),report(status='TIMEOUT'))['Changes'][0]['ConfirmedIPChange']
    assert 'dns_checker_stored_runs 2' in db.metrics()
    with pytest.raises(ValueError): db.put(report('192.0.2.3'),'pc','direct',a)


def test_web_auth_and_ingest(tmp_path):
    token='t'*32; app=create_app(tmp_path/'db.sqlite3','w'*32,{'pc':token,'router':'r'*32}); c=TestClient(app)
    body={'id':str(uuid.uuid4()),'agent':'pc','profile':'vpn','report':report()}
    assert c.get('/').status_code==401
    assert c.post('/api/v1/ingest',json=body).status_code==401
    h={'Authorization':'Bearer '+token}; assert c.post('/api/v1/ingest',json={**body,'agent':'router'},headers=h).status_code==403
    assert c.post('/api/v1/ingest',json=body,headers=h).status_code==200
    assert c.post('/api/v1/ingest',json=body,headers=h).status_code==200
    auth=('checker','w'*32); assert len(c.get('/api/v1/runs',auth=auth).json())==1
    assert c.get('/metrics',auth=auth).status_code==200
    assert c.get('/report/'+body['id'],auth=auth).status_code==200
    assert c.get('/compare',params={'left':body['id'],'right':body['id']},auth=auth).status_code==200
    assert c.post('/api/v1/ingest',content=b'x'*(o.MAX_REPORT+4097),headers=h).status_code==413
    assert c.post('/api/v1/ingest',json={**body,'report':{'Summary':{}}},headers=h).status_code==400


def test_web_escaping(tmp_path):
    db=o.Store(tmp_path/'db.sqlite3'); r=report(); r['Summary']['Domain']='<script>alert(1)</script>'; id=db.put(r)
    c=TestClient(create_app(db.path)); assert '<script>alert(1)</script>' not in c.get('/').text; assert '&lt;script&gt;' in c.get('/report/'+id).text


def test_telegram_and_agent(monkeypatch):
    import httpx
    c=config('--telegram','--collector','https://collector.example'); monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123456:abc'); monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42'); monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','s'*32)
    seen=[]
    def handler(req): seen.append(req); return httpx.Response(200,json={'ok':True})
    def fake(*a,**kw): return httpx.Client(transport=httpx.MockTransport(handler))
    # Сохраняем исходный конструктор, чтобы не рекурсировать при подмене.
    real=httpx.Client
    with patch('observability.httpx.Client',side_effect=lambda *a,**kw:real(transport=httpx.MockTransport(handler))):
        assert o.telegram(c,report('192.0.2.2'),o.compare_reports(report(),report('192.0.2.2')))
        assert not o.telegram(c,report(status='TIMEOUT'),o.compare_reports(report(),report(status='TIMEOUT')))
        o.agent_send(c,report(),str(uuid.uuid4()))
    assert len(seen)==2 and seen[1].headers['Authorization']=='Bearer '+'s'*32
    c['CollectorURL']='http://remote.example'
    with pytest.raises(ValueError): o.agent_send(c,report(),str(uuid.uuid4()))


def test_suite_no_save(tmp_path):
    c=config('--sqlite','--database',str(tmp_path/'db.sqlite3'),'--no-save'); r=report(); suite.enrich(c,r,lambda *a:None)
    assert not (tmp_path/'db.sqlite3').exists()


def test_profile_history_isolation(tmp_path):
    c=config('--sqlite','--database',str(tmp_path/'db.sqlite3'),'--output-dir',str(tmp_path)); r=report(); suite.enrich(c,r,lambda *a:None)
    assert len(o.Store(c['Database']).list())==1
    old=report(); old['Summary']['Profile']='vpn'; (tmp_path/'dns-results-1.json').write_text(json.dumps(old))
    assert d.compare_history(tmp_path,'example.com',report()['Queries'])[1]==0


def test_textual_pilot():
    pytest.importorskip('textual')
    from textual_ui import CheckerApp
    from textual.widgets import DataTable,Input,Button,Switch,Select
    async def run():
        app=CheckerApp(config('--no-save'),d)
        async with app.run_test(size=(130,45)) as pilot:
            await pilot.pause(); assert app.query_one('#Domain',Input).value=='example.com'
            assert app.query_one('#results',DataTable).columns and len(app.query_one('#results',DataTable).columns)==6
            assert d.VERSION in app.title
            button=app.query_one('#full',Button)
            # Pilot.click по умолчанию попадает в угол рамки; нажимаем внутри кнопки.
            assert await pilot.click('#full',offset=(button.region.width//2,button.region.height//2))
            await pilot.pause(0.5)
            assert app.query_one('#Trace',Switch).value
            assert app.query_one('#Transport',Select).value=='All'
            assert not app.running and app.query_one('#NoSave',Switch).value
            app.query_one('#Trace',Switch).value=False
            button.focus(); await pilot.press('enter'); await pilot.pause()
            assert app.query_one('#Trace',Switch).value
    asyncio.run(run())

def test_public_ip_rejects_trailing_content(monkeypatch):
    import httpx
    def fake(t,s,ca):
        return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,content=b'8.8.8.8'+b' '*249+b'garbage')))
    monkeypatch.setattr(n,'client',fake)
    assert all(r['Status']=='ERROR' and r['IP'] is None for r in n.public_ips(config()))


def test_public_ip_rejects_compressed_response(monkeypatch):
    import httpx,gzip
    def fake(t,s,ca):
        def respond(req):
            assert req.headers['Accept-Encoding']=='identity'
            return httpx.Response(200,content=gzip.compress(b'8.8.8.8'),headers={'Content-Encoding':'gzip'})
        return httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(n,'client',fake)
    assert all(r['Status']=='ERROR' for r in n.public_ips(config()))


def test_public_ip_cancel_during_response(monkeypatch):
    import httpx,threading,pytest
    from cancellation import scope,Cancelled
    stop=threading.Event();calls=[]
    def fake(t,s,ca):
        def respond(req):
            calls.append(req.url);stop.set()
            return httpx.Response(200,text='8.8.8.8')
        return httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(n,'client',fake)
    with scope(stop),pytest.raises(Cancelled):n.public_ips(config())
    assert len(calls)==1

def test_http_failed_binding_never_connects(monkeypatch):
    c=config();c['Interface']='missing'
    def fail(*args):raise ValueError('missing')
    monkeypatch.setattr(n,'source_for',fail)
    monkeypatch.setattr(n,'client',lambda *a:pytest.fail('unbound HTTP'))
    monkeypatch.setattr(n.socket,'create_connection',lambda *a,**kw:pytest.fail('unbound TLS'))
    result=n.web_check(c,'https://example.com')
    assert result['Status']=='ERROR' and result['TLS']['Status']=='SKIP'


def test_http_cancel_before_network(monkeypatch):
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    monkeypatch.setattr(n,'client',lambda *a:pytest.fail('network after cancellation'))
    with scope(stop),pytest.raises(Cancelled):n.web_check(config(),'https://example.com')



@pytest.mark.parametrize('mode',['question','truncated','wrong_class','conflict','unrelated_soa'])
def test_trace_rejects_unusable_authoritative_answer(mode):
    def exchange(q,addr):
        r=dns.message.make_response(q);r.flags|=dns.flags.AA
        if mode=='question':
            r.set_rcode(dns.rcode.SERVFAIL);r.question.clear()
        elif mode=='truncated':
            r.flags|=dns.flags.TC;r.answer.append(dns.rrset.from_text('example.com.',60,'IN','A','192.0.2.1'))
        elif mode=='wrong_class':
            r.answer.append(dns.rrset.from_text('example.com.',60,'CH','TXT','"not IN"'))
        elif mode=='conflict':
            r.answer.extend([dns.rrset.from_text('example.com.',60,'IN','A','192.0.2.1'),dns.rrset.from_text('example.com.',60,'IN','CNAME','other.example.com.')])
        else:
            r.authority.append(dns.rrset.from_text('unrelated.net.',60,'IN','SOA','ns.unrelated.net. host.unrelated.net. 1 2 3 4 5'))
        return r
    result=trace.trace('example.com',kind='TXT' if mode=='wrong_class' else 'A',exchange=exchange,max_queries=1)
    assert result['Status']=='BUDGET_EXCEEDED' and not result['Records']


def test_trace_cancel_after_exchange():
    from cancellation import scope,Cancelled
    stop=threading.Event()
    def exchange(q,addr):
        stop.set();return dns.message.make_response(q)
    with scope(stop),pytest.raises(Cancelled):
        trace.trace('example.com',exchange=exchange)


def test_trace_late_response_not_accepted(monkeypatch):
    clock=[0.0]
    monkeypatch.setattr(trace.time,'monotonic',lambda:clock[0])
    def exchange(q,addr):
        clock[0]=2.0
        r=dns.message.make_response(q);r.flags|=dns.flags.AA
        r.answer.append(dns.rrset.from_text('example.com.',60,'IN','A','192.0.2.1'))
        return r
    assert trace.trace('example.com',budget=1,exchange=exchange)['Status']=='BUDGET_EXCEEDED'


@pytest.mark.parametrize('kwargs',[{'timeout':True},{'budget':float('nan')},{'max_queries':0}])
def test_trace_invalid_budget_before_exchange(kwargs):
    with pytest.raises(ValueError):
        trace.trace('example.com',exchange=lambda *a:pytest.fail('invalid budget accessed network'),**kwargs)


@pytest.mark.parametrize('transport,method',[('Auto','udp_with_fallback'),('UDP','udp'),('TCP','tcp'),('DoT','tls'),('DoH','https')])
def test_dns_exchange_rejects_late_response(monkeypatch,transport,method):
    c=config();q=dns.message.make_query('example.com.','A');clock=[0.0]
    monkeypatch.setattr(d.time,'monotonic',lambda:clock[0])
    monkeypatch.setattr(dns.query,'have_doh',True)
    def late(*args,**kwargs):
        clock[0]=2.0
        response=dns.message.make_response(q)
        return (response,False) if transport=='Auto' else response
    monkeypatch.setattr(dns.query,method,late)
    with pytest.raises(TimeoutError,match='deadline'):
        d.exchange(d.load_dns(),q,{'DNS':'127.0.0.1','DoT':'dns.example','DoH':'https://dns.example/dns-query'},transport,1,c)


@pytest.mark.parametrize('timeout',[True,0,-1,float('nan'),float('inf')])
def test_dns_exchange_invalid_timeout_before_io(monkeypatch,timeout):
    c=config();q=dns.message.make_query('example.com.','A')
    monkeypatch.setattr(dns.resolver,'Resolver',lambda *a,**kw:pytest.fail('invalid budget accessed resolver'))
    with pytest.raises(ValueError,match='timeout'):
        d.exchange(d.load_dns(),q,{'DNS':'SYSTEM'},'UDP',timeout,c)


def test_dns_exchange_binding_consumes_deadline(monkeypatch):
    c=config();c['Interface']='vpn';q=dns.message.make_query('example.com.','A');clock=[0.0]
    monkeypatch.setattr(d.time,'monotonic',lambda:clock[0])
    def source(*a):
        clock[0]=2.0
        return '127.0.0.1'
    monkeypatch.setattr(d.network_tools,'source_for',source)
    monkeypatch.setattr(dns.query,'udp',lambda *a,**kw:pytest.fail('expired deadline accessed network'))
    with pytest.raises(TimeoutError,match='deadline'):
        d.exchange(d.load_dns(),q,{'DNS':'127.0.0.1'},'UDP',1,c)


def test_dns_exchange_cancel_before_system_discovery(monkeypatch):
    import threading
    from cancellation import scope,Cancelled
    c=config();q=dns.message.make_query('example.com.','A');stop=threading.Event();stop.set()
    monkeypatch.setattr(dns.resolver,'Resolver',lambda *a,**kw:pytest.fail('cancelled discovery'))
    with scope(stop),pytest.raises(Cancelled):
        d.exchange(d.load_dns(),q,{'DNS':'SYSTEM'},'UDP',1,c)
