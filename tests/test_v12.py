"""Регрессии десяти накопительных релизов стабилизации."""
import json
import pytest
import check_dns as d
from test_v6 import config, report


def test_doctor_privacy(monkeypatch):
    from environment_doctor import inspect
    import socket
    monkeypatch.setattr(socket,'getaddrinfo',lambda *_:pytest.fail('сетевой запрос'))
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','VERY_SECRET_TOKEN')
    cfg=config();cfg['Domain']='private.example';cfg['CollectorURL']='https://secret.example'
    result=inspect(d,cfg);raw=json.dumps(result)
    assert result['Packages']['dnspython']['Installed'] and result['Configuration']['ResolverCount']
    assert all(v not in raw for v in ('VERY_SECRET_TOKEN','private.example','secret.example'))


def test_external_report_hardening(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    from strict_json import loads
    import uuid
    for raw in ('{"x":1,"x":2}','{"x":NaN}','{"x":1e999}','['*30+'0'+']'*30):
        with pytest.raises(ValueError):loads(raw)
    client=TestClient(create_app(tmp_path/'db',agent_tokens={'pc':'a'*32}))
    headers={'Authorization':'Bearer '+'a'*32}
    envelope={'agent':'pc','profile':'direct','id':str(uuid.uuid4()),'report':report()}
    r=client.post('/api/v1/ingest',content=json.dumps(envelope).replace('"agent": "pc"','"agent":"pc","agent":"pc"'),headers=headers)
    assert r.status_code==400
    for value in ('12',-1,1e12,True):
        envelope['report']['Queries'][0]['DNS_ms']=value
        assert client.post('/api/v1/ingest',json=envelope,headers=headers).status_code==400
    envelope['report']['Queries'][0]['DNS_ms']=12
    assert client.post('/api/v1/ingest',json=envelope,headers=headers).status_code==200


def test_ddr_tls_identity(tmp_path):
    import shutil,subprocess,ssl,socket,threading
    from ddr import verify_tls
    if not shutil.which('openssl'):pytest.skip('Нужен openssl')
    def attempt(san):
        cert=tmp_path/'cert.pem';key=tmp_path/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName='+san,'-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);ctx.set_alpn_protocols(['dot'])
        with socket.socket() as server:
            server.bind(('127.0.0.1',0));server.listen(1);server.settimeout(5)
            def handle():
                try:
                    raw,_=server.accept()
                    with raw,ctx.wrap_socket(raw,server_side=True):pass
                except OSError:pass
            t=threading.Thread(target=handle,daemon=True);t.start()
            try:return verify_tls({**config(),'TLSCAFile':str(cert)},'127.0.0.1','localhost',server.getsockname()[1])
            finally:t.join(6)
    assert attempt('DNS:localhost,IP:127.0.0.1')['Status']=='TLS_VERIFIED'
    assert attempt('DNS:localhost')['Status']=='UNVERIFIED'


def signed_fixture():
    import dns.dnssec as sec,dns.name,dns.rrset,dns.message
    if not sec._have_pyca:pytest.skip('Нет backend DNSSEC')
    from cryptography.hazmat.primitives.asymmetric import ec
    root=dns.name.root;zone=dns.name.from_text('example.');keys={};responses={}
    for z in (root,zone):
        private=ec.generate_private_key(ec.SECP256R1());keys[z]=(private,sec.make_dnskey(private.public_key(),'ECDSAP256SHA256',flags=257))
    def sign(rr,z):
        key,pub=keys[z];return dns.rrset.from_rdata(rr.name,60,sec.sign(rr,key,z,pub,lifetime=600))
    def add(rr,z):
        r=dns.message.make_response(dns.message.make_query(rr.name,rr.rdtype));r.answer.extend([rr,sign(rr,z)]);responses[(rr.name,rr.rdtype)]=r;return r
    for z in keys:add(dns.rrset.from_rdata(z,60,keys[z][1]),z)
    add(dns.rrset.from_rdata(zone,60,sec.make_ds(zone,keys[zone][1],'SHA256')),root)
    return zone,responses,sign,add,sec.make_ds(root,keys[root][1],'SHA256').to_text()


def test_dnssec_exact_nodata_and_wildcard():
    import dns.dnssec as sec,dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from trust_chain import chain
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    r=dns.message.make_response(dns.message.make_query(name,'AAAA'));responses[(name,rd.AAAA)]=r
    def run():return chain(lambda n,k:responses[(n,k)],name.to_text(),'AAAA',[anchor],negative=True)
    for kind,rr in [('NSEC',dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. A NSEC RRSIG')),('NSEC3',dns.rrset.from_text(sec.nsec3_hash(name,b'',0,1)+'.example.',60,'IN','NSEC3','1 0 0 - 00000000000000000000000000000000 A RRSIG'))]:
        r.authority[:]=[rr,sign(rr,zone)];result=run();assert result['Status']=='VALID_NODATA' and result['Proof']==kind
    rr=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. CNAME NSEC RRSIG');r.authority[:]=[rr,sign(rr,zone)]
    assert run()['Status']=='INCONCLUSIVE'
    wildcard=dns.rrset.from_text('*.example.',60,'IN','A','192.0.2.1');sig=sign(wildcard,zone)
    actual=dns.rrset.from_text(name,60,'IN','A','192.0.2.1');expanded=dns.message.make_response(dns.message.make_query(name,'A'));expanded.answer.extend([actual,dns.rrset.from_rdata(name,60,*sig)]);responses[(name,rd.A)]=expanded
    assert chain(lambda n,k:responses[(n,k)],str(name),'A',[anchor])['Status']!='VALID'


def test_dnssec_signed_alias_chain():
    import dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from trust_chain import chain
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('alias.example.');target=dns.name.from_text('www.example.')
    rr=dns.rrset.from_text(name,60,'IN','CNAME',str(target));r=dns.message.make_response(dns.message.make_query(name,'A'));r.answer.extend([rr,sign(rr,zone)]);responses[(name,rd.A)]=r
    add(dns.rrset.from_text(target,60,'IN','A','192.0.2.4'),zone)
    run=lambda:chain(lambda n,k:responses[(n,k)],str(name),'A',[anchor])
    result=run();assert result['Status']=='VALID' and result['CanonicalName']==str(target) and len(result['CNAME'])==1
    r.answer[0]=dns.rrset.from_text(name,60,'IN','CNAME','bad.example.');assert run()['Status']=='INVALID_SIGNATURE'
    rr=dns.rrset.from_text(name,60,'IN','CNAME',str(name));r.answer[:]=[rr,sign(rr,zone)];assert run()['Status']=='INCONCLUSIVE'


def test_secure_transport_custom_port(monkeypatch):
    import dns.query,dns.message,secure_lab
    cfg=config();q=dns.message.make_query('example.com','A');seen=[]
    def exchange(q,endpoint,**kwargs):
        seen.append((endpoint,kwargs));return dns.message.make_response(q)
    monkeypatch.setattr(dns.query,'https',exchange)
    monkeypatch.setattr(dns.query,'have_doh',True)
    d.exchange(d.load_dns(),q,{'DNS':'127.0.0.1','DoH':'https://localhost:8443/dns-query'},'DoH',2,cfg)
    assert seen[-1][1]['port']==8443
    monkeypatch.setattr(dns.query,'have_doh',False)
    with pytest.raises(ValueError):d.exchange(d.load_dns(),q,{'DNS':'127.0.0.1','DoH':'https://localhost/dns-query'},'DoH',2,cfg)
    monkeypatch.setattr(secure_lab.dns.quic,'have_quic',True)
    result=secure_lab.quic_probe(cfg,d,'example.com','A','127.0.0.1','https://localhost/dns-query','H3',8443)
    assert seen[-1][0]=='https://localhost:8443/dns-query' and seen[-1][1]['port']==8443 and result['Status']=='NO_RECORDS'
    with pytest.raises(ValueError):secure_lab.quic_probe(cfg,d,'example.com','A','127.0.0.1','localhost','DoQ',0)


def test_live_doh_and_dot(tmp_path):
    import shutil,subprocess,ssl,socket,threading,struct
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    import dns.message,dns.rrset
    from leak_tcp import read_exact
    import time
    if not shutil.which('openssl'):pytest.skip('Нужен openssl')
    cert=tmp_path/'cert.pem';key=tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
    def answer(wire):
        q=dns.message.from_wire(wire);r=dns.message.make_response(q);r.answer.append(dns.rrset.from_text('example.com.',30,'IN','A','192.0.2.10'));return r.to_wire()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_POST(self):
            raw=answer(self.rfile.read(int(self.headers['Content-Length'])));self.send_response(200);self.send_header('Content-Type','application/dns-message');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    cfg={**config(),'TLSCAFile':str(cert)};q=dns.message.make_query('example.com','A')
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        server.socket=ctx.wrap_socket(server.socket,server_side=True);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            r,_,_=d.exchange(d.load_dns(),q,{'DNS':'127.0.0.1','DoH':f'https://localhost:{server.server_port}/dns-query'},'DoH',3,cfg);assert r.answer[0][0].address=='192.0.2.10'
        finally:server.shutdown();t.join(3)
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(5)
        def serve():
            raw,_=listener.accept()
            with raw,ctx.wrap_socket(raw,server_side=True) as conn:
                deadline=time.monotonic()+5;n=struct.unpack('!H',read_exact(conn,2,deadline))[0];r=answer(read_exact(conn,n,deadline));conn.sendall(struct.pack('!H',len(r))+r)
        t=threading.Thread(target=serve,daemon=True);t.start()
        try:
            r,_,_=d.exchange(d.load_dns(),q,{'DNS':'127.0.0.1','DoT':'localhost','DoTPort':listener.getsockname()[1]},'DoT',3,cfg);assert r.answer[0][0].address=='192.0.2.10'
        finally:t.join(6)


def test_bind_leak_log_exact_nonce(tmp_path):
    from leak_lab import challenge
    from leak_log import read
    nonce='ab'*16;zone='test.example.com';name=challenge(zone,nonce);p=tmp_path/'queries.log'
    p.write_text(f'client @0x123 192.0.2.1#12345 ({name}): query: {name} IN A +\nclient 2001:db8::1#12345 ({name}): query: {name.upper()} IN AAAA +\nclient 192.0.2.77#12345 (private.example): query: private.example IN A +\nclient 192.0.2.99#12345 ({name}): query: {name}evil IN A +\n')
    result=read(p,zone,nonce,['192.0.2.0/24']);assert result['Assessment']['Status']=='UNEXPECTED_SOURCE'
    assert len(result['Observations'])==2 and 'private.example' not in json.dumps(result) and '192.0.2.99' not in json.dumps(result)


def test_atomic_backup_and_db_audit(tmp_path,monkeypatch):
    import database_tools as db
    from observability import Store
    source=tmp_path/'source.sqlite3';target=tmp_path/'copy.sqlite3';store=Store(source);ident=store.put(report())
    assert db.audit(source)['Status']=='OK'
    orig=db.check
    def fail(conn):raise ValueError('copy failed')
    monkeypatch.setattr(db,'check',fail)
    with pytest.raises(ValueError):db.backup(source,target)
    assert not target.exists() and not list(tmp_path.glob('*.partial'))
    monkeypatch.setattr(db,'check',orig)
    assert db.backup(source,target)['Status']=='OK'
    with pytest.raises(FileExistsError):db.backup(source,target)
    with store.connect() as c:c.execute('UPDATE runs SET successful=0 WHERE id=?',(ident,))
    result=db.audit(source);assert result['Status']=='INCONSISTENT' and result['Examples']==[ident]
    assert db.audit(target)['Status']=='OK'


def test_signed_nxdomain_proofs():
    import dns.dnssec as sec,dns.name,dns.rrset,dns.message,dns.rcode,dns.rdatatype as rd
    from trust_chain import chain
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.example.');r=dns.message.make_response(dns.message.make_query(name,'A'));r.set_rcode(dns.rcode.NXDOMAIN);responses[(name,rd.A)]=r
    run=lambda:chain(lambda n,k:responses[(n,k)],str(name),'A',[anchor],negative=True)
    rr=dns.rrset.from_text(zone,60,'IN','NSEC','zzz.example. SOA NS NSEC RRSIG');r.authority[:]=[rr,sign(rr,zone)];assert run()['Status']=='VALID_NXDOMAIN'
    # Существующий wildcard: предыдущее звено заканчивается на wildcard, не покрывает его.
    rr=dns.rrset.from_text(zone,60,'IN','NSEC','*.example. SOA NS NSEC RRSIG');r.authority[:]=[rr,sign(rr,zone)];assert run()['Status']=='INCONCLUSIVE'
    hashed=sec.nsec3_hash(zone,b'',0,1);rr=dns.rrset.from_text(hashed+'.example.',60,'IN','NSEC3',f'1 0 0 - {hashed} SOA NS RRSIG');r.authority[:]=[rr,sign(rr,zone)];assert run()['Status']=='VALID_NXDOMAIN'
    rr=dns.rrset.from_text(hashed+'.example.',60,'IN','NSEC3',f'1 1 0 - {hashed} SOA NS RRSIG');r.authority[:]=[rr,sign(rr,zone)];assert run()['Status']=='INCONCLUSIVE'



@pytest.mark.parametrize('transport',['DoQ','H3'])
@pytest.mark.parametrize('mode',['cancel','late','truncated','missing_question'])
def test_secure_transport_evidence_boundary(monkeypatch,transport,mode):
    import threading,dns.message,dns.flags,dns.rcode,secure_lab
    from cancellation import scope,Cancelled
    stop=threading.Event();clock=[0.0]
    monkeypatch.setattr(secure_lab.dns.quic,'have_quic',True)
    monkeypatch.setattr(secure_lab.time,'monotonic',lambda:clock[0])
    def exchange(q,*args,**kwargs):
        r=dns.message.make_response(q)
        if mode=='cancel':stop.set()
        elif mode=='late':clock[0]=10.0
        elif mode=='truncated':r.flags|=dns.flags.TC
        else:r.set_rcode(dns.rcode.SERVFAIL);r.question.clear()
        return r
    monkeypatch.setattr(secure_lab.dns.query,'quic' if transport=='DoQ' else 'https',exchange)
    cfg={**config(),'DnsTimeoutSeconds':1}
    endpoint='localhost' if transport=='DoQ' else 'https://localhost/dns-query'
    def run():return secure_lab.quic_probe(cfg,d,'example.com','A','127.0.0.1',endpoint,transport)
    with scope(stop):
        if mode=='cancel':
            with pytest.raises(Cancelled):run()
        else:
            result=run()
            assert result['Status']==('TIMEOUT' if mode=='late' else 'ERROR')
            assert result['Records']=={}


@pytest.mark.parametrize('timeout',[True,0,float('nan'),float('inf')])
def test_ddr_http_invalid_timeout_before_io(timeout):
    from ddr_http import post
    with pytest.raises(ValueError,match='срок'):
        post(None,'localhost',443,'/dns-query',b'x'*12,timeout)


def test_ddr_http_cancel_before_frame_processing(monkeypatch):
    import threading,ddr_http
    from cancellation import scope,Cancelled
    stop=threading.Event()
    class Conn:
        def settimeout(self,timeout):pass
        def sendall(self,data):pass
        def recv(self,size):
            stop.set()
            return b'invalid frame'
    with scope(stop),pytest.raises(Cancelled):
        ddr_http.post(Conn(),'localhost',443,'/dns-query',b'x'*12,1)



@pytest.mark.parametrize('explicit',[False,True])
def test_dnssec_chain_cancel_before_request(explicit):
    import threading
    from cancellation import scope,Cancelled
    from trust_chain import chain
    stop=threading.Event();stop.set()
    with scope(None if explicit else stop),pytest.raises(Cancelled):
        chain(lambda *a:pytest.fail('cancelled chain reached network'),'example.','A',[],stop=stop if explicit else None)


def test_dnssec_chain_bounded_anchor_iterator():
    from trust_chain import chain
    count=[]
    def anchors():
        while True:
            count.append(1)
            if len(count)>9:pytest.fail('unbounded anchors consumed')
            yield 'invalid'
    with pytest.raises(ValueError,match='1–8'):
        chain(lambda *a:pytest.fail('invalid anchor list reached network'),'example.','A',anchors())
    assert len(count)==9


def test_dnssec_chain_cancel_after_request():
    import threading,dns.message
    from cancellation import scope,Cancelled
    from trust_chain import chain
    _,_,_,_,anchor=signed_fixture()
    stop=threading.Event()
    def request(name,kind):
        stop.set();return dns.message.make_response(dns.message.make_query(name,kind))
    with scope(stop),pytest.raises(Cancelled):
        chain(request,'example.','A',[anchor])


def test_dnssec_direct_probe_cancel_after_request(monkeypatch):
    import threading,dns.message,dnssec_lab
    from cancellation import scope,Cancelled
    stop=threading.Event()
    def request(dns,q,*args):
        stop.set();return dns.message.make_response(q),'127.0.0.1','UDP'
    monkeypatch.setattr(d,'exchange',request)
    with scope(stop),pytest.raises(Cancelled):
        dnssec_lab.probe(config(),d,'example.','invalid','example.','A','127.0.0.1','UDP')


def test_dnssec_chain_cancel_after_crypto(monkeypatch):
    import threading,dns.dnssec,dns.rrset
    from trust_chain import chain
    from cancellation import scope,Cancelled
    zone,responses,_,add,anchor=signed_fixture()
    add(dns.rrset.from_text('example.',60,'IN','A','192.0.2.1'),zone)
    stop=threading.Event()
    original=dns.dnssec.validate
    def validate(*args,**kwargs):
        original(*args,**kwargs);stop.set()
    monkeypatch.setattr(dns.dnssec,'validate',validate)
    with scope(stop),pytest.raises(Cancelled):
        chain(lambda n,k:responses[n,k],'example.','A',[anchor])
