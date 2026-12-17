"""Регрессии 14.1–15.0."""
import json
import pytest
import check_dns as d
from test_v6 import config, report


def test_corrupt_history_persistence(tmp_path):
    from observability import Store
    from suite import enrich
    cfg=config('--sqlite','--database',str(tmp_path/'db'))
    store=Store(cfg['Database']);ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',('not JSON',ident))
    messages=[];enrich(cfg,report(),messages.append)
    assert len(store.list())==2 and any('Повреждённая история' in m for m in messages)


def test_json_unicode_and_support_import(tmp_path):
    from strict_json import loads
    from tools_cli import main
    for value in (r'{"\ud800":1}',r'{"x":"\udfff"}'):
        with pytest.raises(ValueError):loads(value)
    assert loads(r'"\ud83d\ude00"')=='😀'
    p=tmp_path/'report.json';p.write_text('{"Summary":{},"Summary":{}}')
    dest=tmp_path/'support.zip'
    assert main(['support-pack',str(p),str(dest)],d)==2 and not dest.exists()


def wildcard_fixture():
    import dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from test_v12 import signed_fixture
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    wild=dns.rrset.from_text('*.example.',60,'IN','A','192.0.2.1')
    r=dns.message.make_response(dns.message.make_query(name,'A'))
    r.answer.extend([dns.rrset.from_text(name,60,'IN','A','192.0.2.1'),dns.rrset.from_rdata(name,60,*sign(wild,zone))]);responses[(name,rd.A)]=r
    from trust_chain import chain
    return zone,sign,r,lambda:chain(lambda n,k:responses[(n,k)],str(name),'A',[anchor])


def test_nsec_positive_wildcard():
    import dns.rrset
    zone,sign,r,run=wildcard_fixture()
    assert run()['Status']!='VALID'
    ce=dns.rrset.from_text(zone,60,'IN','NSEC','a.example. SOA NS DNSKEY NSEC RRSIG')
    cover=dns.rrset.from_text('a.example.',60,'IN','NSEC','z.example. A NSEC RRSIG')
    r.authority.extend([ce,sign(ce,zone),cover,sign(cover,zone)])
    assert run()['Status']=='VALID'
    r.authority[-2]=dns.rrset.from_text('a.example.',60,'IN','NSEC','zz.example. A NSEC RRSIG')
    assert run()['Status']!='VALID'


def test_nsec3_positive_wildcard():
    import dns.dnssec,dns.rrset
    zone,sign,r,run=wildcard_fixture()
    h=dns.dnssec.nsec3_hash(zone,b'',0,1)
    # Один кольцевой интервал тестовой зоны; CE существует, next closer отсутствует.
    proof=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 0 0 - {h} SOA NS DNSKEY RRSIG')
    r.authority.extend([proof,sign(proof,zone)])
    assert run()['Status']=='VALID'
    opt=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 1 0 - {h} SOA NS DNSKEY RRSIG')
    r.authority[:]=[opt,sign(opt,zone)]
    assert run()['Status']!='VALID'


def test_pinned_root_anchors(tmp_path):
    import datetime as dt,hashlib
    from root_anchors import load
    p=tmp_path/'anchors.xml'
    def item(start,end=None):
        attr=f'validFrom="{start}"'+(f' validUntil="{end}"' if end else '')
        return f'<KeyDigest {attr}><KeyTag>123</KeyTag><Algorithm>13</Algorithm><DigestType>2</DigestType><Digest>{"ab"*32}</Digest></KeyDigest>'
    p.write_text('<TrustAnchor><Zone>.</Zone>'+item('2020-01-01T00:00:00Z','2021-01-01T00:00:00Z')+item('2025-01-01T00:00:00Z')+'</TrustAnchor>')
    digest=hashlib.sha256(p.read_bytes()).hexdigest();now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    assert len(load(p,digest,now))==1
    with pytest.raises(ValueError):load(p,'0'*64,now)
    with pytest.raises(ValueError):load(p,digest,dt.datetime(2024,1,1,tzinfo=dt.timezone.utc))

def test_ddr_dot_transaction(tmp_path):
    import shutil,subprocess,ssl,socket,threading,struct,time
    import dns.message,dns.rrset
    from ddr import verify_tls
    from leak_tcp import read_exact
    if not shutil.which('openssl'):pytest.skip('Нужен openssl')
    cert=tmp_path/'cert.pem';key=tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);ctx.set_alpn_protocols(['dot'])
    def attempt(wrong):
        with socket.socket() as server:
            server.bind(('127.0.0.1',0));server.listen(1);server.settimeout(5)
            def handle():
                try:
                    raw,_=server.accept()
                    with raw,ctx.wrap_socket(raw,server_side=True) as conn:
                        deadline=time.monotonic()+4;length=struct.unpack('!H',read_exact(conn,2,deadline))[0]
                        q=dns.message.from_wire(read_exact(conn,length,deadline));r=dns.message.make_response(q)
                        if wrong:r.id=(q.id+1)%65536
                        wire=r.to_wire();conn.sendall(struct.pack('!H',len(wire))+wire)
                except (OSError,EOFError):pass
            t=threading.Thread(target=handle,daemon=True);t.start()
            try:return verify_tls({**config(),'TLSCAFile':str(cert)},'127.0.0.1','localhost',server.getsockname()[1],query='example.com')
            finally:t.join(6)
    assert attempt(False)['Status']=='DNS_VERIFIED'
    assert attempt(True)['Status']=='DNS_ERROR'


def test_wildcard_nsec_nodata():
    import dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    r=dns.message.make_response(dns.message.make_query(name,'AAAA'));responses[(name,rd.AAAA)]=r
    ce=dns.rrset.from_text(zone,60,'IN','NSEC','*.example. SOA NS DNSKEY NSEC RRSIG')
    wild=dns.rrset.from_text('*.example.',60,'IN','NSEC','z.example. A NSEC RRSIG')
    r.authority.extend([ce,sign(ce,zone),wild,sign(wild,zone)])
    run=lambda:chain(lambda n,k:responses[(n,k)],str(name),'AAAA',[anchor],negative=True)
    result=run();assert result['Status']=='VALID_NODATA' and result['Wildcard'] is True,result
    wild=dns.rrset.from_text('*.example.',60,'IN','NSEC','z.example. AAAA NSEC RRSIG')
    r.authority[-2:]=[wild,sign(wild,zone)]
    assert run()['Status']!='VALID_NODATA'


def test_ci_required_cases(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'results.xml';p.write_text('<testsuite><testcase name="real"/><testcase name="missing"><skipped/></testcase></testsuite>')
    assert check(p,['real'])==2
    for name in ('missing','not-run'):
        with pytest.raises(ValueError):check(p,[name])


def test_availability_bad_timestamp(tmp_path):
    import datetime as dt
    from observability import Store
    from availability import summarize
    s=Store(tmp_path/'db');ident=s.put(report(),'pc','direct')
    with s.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',('2026-01-01T12:xx',ident))
    r=summarize(s,'pc','direct','example.com',now=dt.datetime(2026,1,2,tzinfo=dt.timezone.utc),interval=60)
    assert r['Coverage']['InvalidTimestamps']==1 and r['Coverage']['ObservedSlots']==0


def test_release_verifier(tmp_path):
    import zipfile,hashlib
    from release_verify import verify
    p=tmp_path/'public.zip'
    with zipfile.ZipFile(p,'w') as z:
        for name,data in [('check_dns.py',"VERSION = '15.0.0'"),('pyproject.toml','version = "15.0.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+name,data)
    result=verify(p,hashlib.sha256(p.read_bytes()).hexdigest());assert result['Version']=='15.0.0' and result['HashVerified']
    with pytest.raises(ValueError):verify(p,'0'*64)
    with zipfile.ZipFile(p,'a') as z:z.writestr('dns-checker/../secret','secret')
    with pytest.raises(ValueError):verify(p)


def test_nsec3_wildcard_nodata():
    import dns.dnssec,dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    wild=dns.name.from_text('*.example.')
    apex_hash=dns.dnssec.nsec3_hash(zone,b'',0,1);wild_hash=dns.dnssec.nsec3_hash(wild,b'',0,1)
    records=sorted([(apex_hash,'SOA NS DNSKEY RRSIG'),(wild_hash,'A RRSIG')])
    r=dns.message.make_response(dns.message.make_query(name,'AAAA'));responses[(name,rd.AAAA)]=r
    for i,(h,types) in enumerate(records):
        nxt=records[(i+1)%len(records)][0];rr=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 0 0 - {nxt} {types}');r.authority.extend([rr,sign(rr,zone)])
    run=lambda:chain(lambda n,k:responses[(n,k)],str(name),'AAAA',[anchor],negative=True)
    result=run();assert result['Status']=='VALID_NODATA' and result['Wildcard'] is True,result
    # Tampered unsigned bitmap cannot validate.
    index=0 if records[0][0]==wild_hash else 2
    nxt=records[(index//2+1)%2][0];r.authority[index]=dns.rrset.from_text(wild_hash+'.example.',60,'IN','NSEC3',f'1 0 0 - {nxt} TXT RRSIG')
    assert run()['Status']!='VALID_NODATA'



@pytest.mark.parametrize('timeout',[True,0,float('inf'),float('nan')])
def test_ddr_tls_invalid_deadline_before_network(monkeypatch,timeout):
    import ddr,socket
    from test_v6 import config
    monkeypatch.setattr(socket,'create_connection',lambda *a,**kw:pytest.fail('invalid deadline reached network'))
    with pytest.raises(ValueError,match='срок'):
        ddr.verify_tls({**config(),'DnsTimeoutSeconds':timeout},'127.0.0.1','localhost')


@pytest.mark.parametrize('phase',['connect','handshake','dns'])
def test_ddr_tls_single_budget(monkeypatch,phase):
    import ddr,socket,ssl,struct,dns.message
    from types import SimpleNamespace
    from test_v6 import config
    clock=[0.0];timeouts=[]
    monkeypatch.setattr(ddr,'time',SimpleNamespace(monotonic=lambda:clock[0]))
    class Conn:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def settimeout(self,value):timeouts.append(value)
        def getpeercert(self):return {'subjectAltName':[('IP Address','127.0.0.1')]}
        def selected_alpn_protocol(self):return 'dot'
        def version(self):return 'TLSv1.3'
        def sendall(self,wire):
            assert phase=='dns'
            clock[0]=1.1
        def recv(self,*args):pytest.fail('expired transaction read bytes')
    conn=Conn()
    class Context:
        def set_alpn_protocols(self,values):pass
        def wrap_socket(self,*args,**kwargs):
            if phase=='handshake':clock[0]=1.1
            else:clock[0]=0.6
            return conn
    def connect(*args,**kwargs):
        assert kwargs['timeout']==1
        clock[0]=1.1 if phase=='connect' else 0.2
        return conn
    monkeypatch.setattr(ssl,'create_default_context',lambda **kw:Context())
    monkeypatch.setattr(socket,'create_connection',connect)
    result=ddr.verify_tls({**config(),'DnsTimeoutSeconds':1},'127.0.0.1','localhost',query='example.com')
    assert result['Status']==('DNS_ERROR' if phase=='dns' else 'UNVERIFIED')
    assert 'срок' in result['Error']
    assert all(0<value<=1 for value in timeouts)


def test_ddr_tls_cancel_during_connection(monkeypatch):
    import ddr,socket,threading
    from cancellation import scope,Cancelled
    from test_v6 import config
    stop=threading.Event()
    class Conn:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def settimeout(self,value):pytest.fail('cancelled connection reached TLS')
    def connect(*a,**kw):
        stop.set();return Conn()
    monkeypatch.setattr(socket,'create_connection',connect)
    with scope(stop),pytest.raises(Cancelled):
        ddr.verify_tls(config(),'127.0.0.1','localhost')
