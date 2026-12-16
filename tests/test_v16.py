"""Регрессионные тесты серии 15.1–16.0."""
import pytest


def test_release_path_collision(tmp_path):
    import zipfile
    from release_verify import verify
    for names in [('folder','folder/a'),('folder/a','folder'),('é','e\u0301')]:
        p=tmp_path/'test.zip'
        with zipfile.ZipFile(p,'w') as z:
            for name,text in [('check_dns.py',"VERSION = '15.1.0'"),('pyproject.toml','version = "15.1.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+name,text)
            for n in names:z.writestr('dns-checker/'+n,'x')
        with pytest.raises(ValueError):verify(p)


def test_nxdomain_conflicting_owner():
    import dns.message,dns.name,dns.rrset,dns.rcode,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from dnssec_negative import nx_proofs
    zone,_,sign,_,_=signed_fixture();name=dns.name.from_text('www.example.')
    r=dns.message.make_response(dns.message.make_query(name,'A'));r.set_rcode(dns.rcode.NXDOMAIN)
    ce=dns.rrset.from_text(zone,60,'IN','NSEC','a.example. SOA NS DNSKEY NSEC RRSIG')
    cover=dns.rrset.from_text('a.example.',60,'IN','NSEC','z.example. A NSEC RRSIG')
    r.authority.extend([ce,sign(ce,zone),cover,sign(cover,zone)])
    assert nx_proofs(r,name,rd.A)[1]==zone
    r.authority.append(dns.rrset.from_text('a.example.',60,'IN','NSEC','www.example. A NSEC RRSIG'))
    with pytest.raises(ValueError):nx_proofs(r,name,rd.A)
    r.authority.pop();other=dns.rrset.from_text('child.www.example.',60,'IN','NSEC','z.example. A NSEC RRSIG')
    r.authority.extend([other,sign(other,zone)])
    with pytest.raises(ValueError):nx_proofs(r,name,rd.A)


@pytest.mark.parametrize('dname',[False,True])
def test_negative_alias_chain(dname):
    import dns.name,dns.rrset,dns.message,dns.rcode,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.old.example.');target=dns.name.from_text('www.new.example.')
    alias=dns.rrset.from_text(name,60,'IN','CNAME',str(target))
    r=dns.message.make_response(dns.message.make_query(name,'AAAA'));r.set_rcode(dns.rcode.NXDOMAIN)
    if dname:
        rr=dns.rrset.from_text('old.example.',60,'IN','DNAME','new.example.');r.answer.extend([rr,sign(rr,zone),alias])
    else:r.answer.extend([alias,sign(alias,zone)])
    responses[(name,rd.AAAA)]=r
    end=dns.message.make_response(dns.message.make_query(target,'AAAA'))
    rr=dns.rrset.from_text(target,60,'IN','NSEC','zzz.example. A RRSIG NSEC');end.authority.extend([rr,sign(rr,zone)]);responses[(target,rd.AAAA)]=end
    run=lambda:chain(lambda n,k:responses[(n,k)],str(name),'AAAA',[anchor],negative=True)
    assert run()['Status']=='VALID_NODATA' and run()['CanonicalName']==str(target),run()
    if dname:r.answer[-1]=dns.rrset.from_text(name,60,'IN','CNAME','bad.example.')
    else:r.answer[0]=dns.rrset.from_text(name,60,'IN','CNAME','bad.example.')
    assert not run()['Status'].startswith('VALID')


def test_exact_nsec3_optout():
    import dns.name,dns.rrset,dns.message,dns.dnssec,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    h=dns.dnssec.nsec3_hash(name,b'',0,1);r=dns.message.make_response(dns.message.make_query(name,'AAAA'));responses[(name,rd.AAAA)]=r
    for bitmap,expected in [('A RRSIG','VALID_NODATA'),('NS RRSIG','INCONCLUSIVE'),('AAAA RRSIG','INCONCLUSIVE')]:
        rr=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 1 0 - {h} {bitmap}');r.authority[:]=[rr,sign(rr,zone)]
        assert chain(lambda n,k:responses[(n,k)],str(name),'AAAA',[anchor],negative=True)['Status']==expected


def test_ddr_h2_transaction(tmp_path):
    import shutil,subprocess,ssl,socket,threading
    import dns.message
    import h2.connection,h2.config,h2.events
    from ddr import verify_tls
    from test_v6 import config
    if not shutil.which('openssl'):pytest.skip('Нужен openssl')
    cert=tmp_path/'cert.pem';key=tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);ctx.set_alpn_protocols(['h2'])
    def attempt(media):
        errors=[]; client_done=threading.Event()
        with socket.socket() as server:
            server.bind(('127.0.0.1',0));server.listen(1);server.settimeout(5)
            def handle():
                try:
                    raw,_=server.accept()
                    with raw,ctx.wrap_socket(raw,server_side=True) as conn:
                        conn.settimeout(4);h=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False,header_encoding='ascii'));h.initiate_connection();conn.sendall(h.data_to_send());body=b''
                        while True:
                            data=conn.recv(16384)
                            if not data:break
                            for event in h.receive_data(data):
                                if isinstance(event,h2.events.RequestReceived):assert dict(event.headers)[':path']=='/dns-query'
                                if isinstance(event,h2.events.DataReceived):body+=event.data;h.acknowledge_received_data(event.flow_controlled_length,event.stream_id)
                                if isinstance(event,h2.events.StreamEnded):
                                    wire=dns.message.make_response(dns.message.from_wire(body)).to_wire();h.send_headers(event.stream_id,[(':status','200'),('content-type',media)]);h.send_data(event.stream_id,wire,end_stream=True);conn.sendall(h.data_to_send())
                                    # Keep TLS alive while the client processes SETTINGS and the answer.
                                    # Immediate close with unread control frames can reset TCP on Windows.
                                    if not client_done.wait(10):raise TimeoutError('DDR client did not finish')
                                    return
                            data=h.data_to_send()
                            if data:conn.sendall(data)
                except Exception as exc:errors.append(exc)
            t=threading.Thread(target=handle,daemon=True);t.start()
            try:result=verify_tls({**config(),'TLSCAFile':str(cert)},'127.0.0.1','localhost',server.getsockname()[1],'h2',query='example.com',path='/dns-query')
            finally:
                client_done.set();t.join(6)
            assert not t.is_alive(), 'DDR server did not terminate'
            assert not errors,errors
            return result
    verified=attempt('application/dns-message')
    if verified['Status']!='DNS_VERIFIED':pytest.fail(repr(verified),pytrace=False)
    assert attempt('text/html')['Status']=='DNS_ERROR'
    with pytest.raises(ValueError):verify_tls(config(),'127.0.0.1','localhost',443,'h2',query='example.com',path='//bad.example/')


def test_root_cms_local(tmp_path):
    import subprocess,shutil,hashlib
    from root_anchors import load_cms
    if not shutil.which('openssl'):pytest.skip('Нужен OpenSSL 3')
    if not subprocess.check_output(['openssl','version']).startswith(b'OpenSSL 3.'):pytest.skip('Нужен OpenSSL 3')
    xml=tmp_path/'anchors.xml';sig=tmp_path/'sig.der';cert=tmp_path/'ca.pem';key=tmp_path/'key.pem'
    xml.write_text('<TrustAnchor><Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag>123</KeyTag><Algorithm>13</Algorithm><DigestType>2</DigestType><Digest>'+'ab'*32+'</Digest></KeyDigest></TrustAnchor>')
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Local Test CA','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    subprocess.run(['openssl','cms','-sign','-binary','-in',str(xml),'-signer',str(cert),'-inkey',str(key),'-outform','DER','-out',str(sig)],check=True,capture_output=True)
    pin=hashlib.sha256(cert.read_bytes()).hexdigest()
    assert len(load_cms(xml,sig,cert,pin))==1
    with pytest.raises(ValueError):load_cms(xml,sig,cert,'0'*64)
    xml.write_bytes(xml.read_bytes().replace(b'abab',b'cdcd',1))
    with pytest.raises(ValueError):load_cms(xml,sig,cert,pin)


def test_tui_ddr_transaction_dialog(monkeypatch):
    import next_ui,ddr,check_dns as engine
    from test_v6 import config
    from types import SimpleNamespace
    choices=iter(['ddr_verify','127.0.0.1','localhost','h2','443','example.com','/dns-query'])
    calls=[]
    monkeypatch.setattr(next_ui,'radiolist_dialog',lambda **kw:None)
    monkeypatch.setattr(next_ui,'input_dialog',lambda **kw:None)
    def run(*args,**kwargs):return next(choices)
    ui=SimpleNamespace(cfg=config(),engine=engine,style=None,run_dialog=run,start_lab=lambda title,fn:fn())
    monkeypatch.setattr(ddr,'verify_tls',lambda *args,**kwargs:calls.append((args[1:],kwargs)) or {'Status':'DNS_VERIFIED'})
    assert next_ui.action(ui) is True
    assert calls==[(('127.0.0.1','localhost',443,'h2'),{'query':'example.com','path':'/dns-query'})]


def test_database_readonly_snapshot(tmp_path):
    from database_tools import open_readonly,inspect,backup
    from observability import Store
    from test_v6 import report
    import sqlite3
    from contextlib import closing
    store=Store(tmp_path/'history.sqlite3');store.put(report())
    with closing(open_readonly(store.path)) as c:
        assert c.execute('PRAGMA query_only').fetchone()==(1,)
        assert c.execute('PRAGMA trusted_schema').fetchone()==(0,)
        c.execute('BEGIN');assert c.execute('SELECT count(*) FROM runs').fetchone()==(1,)
        store.put(report())
        assert c.execute('SELECT count(*) FROM runs').fetchone()==(1,)
        with pytest.raises(sqlite3.OperationalError):c.execute('DELETE FROM runs')
    assert inspect(store.path)['Counts']['runs']==2
    assert backup(store.path,tmp_path/'backup.sqlite3')['Counts']['runs']==2


def test_release_windows_names(tmp_path):
    import zipfile
    from release_verify import verify
    for invalid in ('a?.txt','a*.txt','COM¹.txt','LPT²','a|b','a<z'):
        p=tmp_path/'test.zip'
        with zipfile.ZipFile(p,'w') as z:
            for name,text in [('check_dns.py',"VERSION = '15.9.0'"),('pyproject.toml','version = "15.9.0"'),('config.json','{}'),('README.md','readme'),(invalid,'x')]:z.writestr('dns-checker/'+name,text)
        with pytest.raises(ValueError):verify(p)


def test_ci_rejects_other_failures(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'results.xml';p.write_text('<testsuite><testcase name="real"/><testcase name="other"><failure/></testcase></testsuite>')
    with pytest.raises(ValueError):check(p,['real'])
    p.write_text('<testsuite><testcase name="real"/></testsuite>')
    with pytest.raises(ValueError):check(p,['real','real'])
    assert check(p,['real'])==1
