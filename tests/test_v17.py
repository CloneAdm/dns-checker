"""Регрессии накопительных релизов 16.1–17.0."""
import pytest


def test_exact_insecure_delegation():
    import dns.name,dns.message,dns.rrset,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('child.example.')
    r=dns.message.make_response(dns.message.make_query(name,'DS'));responses[name,rd.DS]=r
    rr=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. NS NSEC RRSIG');r.authority.extend([rr,sign(rr,zone)])
    run=lambda:chain(lambda n,k:responses[n,k],str(name),'DS',[anchor],negative=True,parent=str(zone))
    assert run()['Status']=='INSECURE_DELEGATION',run()
    r.authority[0]=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. NS DS NSEC RRSIG')
    assert run()['Status']=='INCONCLUSIVE'


def test_optout_possible_delegation():
    import dns.name,dns.message,dns.rrset,dns.dnssec,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('child.example.')
    r=dns.message.make_response(dns.message.make_query(name,'DS'));responses[name,rd.DS]=r
    h=dns.dnssec.nsec3_hash(zone,b'',0,1)
    rr=dns.rrset.from_text(h+'.'+str(zone),60,'IN','NSEC3',f'1 1 0 - {h} SOA NS DNSKEY RRSIG');r.authority.extend([rr,sign(rr,zone)])
    run=lambda:chain(lambda n,k:responses[n,k],str(name),'DS',[anchor],negative=True,parent=str(zone))
    assert run()['Status']=='OPTOUT_POSSIBLE',run()
    rr=dns.rrset.from_text(h+'.'+str(zone),60,'IN','NSEC3',f'1 0 0 - {h} SOA NS DNSKEY RRSIG');r.authority[:]=[rr,sign(rr,zone)]
    assert run()['Status']=='INCONCLUSIVE'


def test_anchor_stage_no_overwrite(tmp_path,monkeypatch):
    import httpx,root_anchors,zipfile,hashlib
    from anchor_update import stage
    ca=tmp_path/'ca.pem';ca.write_bytes(b'ca');pin=hashlib.sha256(b'ca').hexdigest()
    seen=[]
    def handler(request):
        seen.append(str(request.url));return httpx.Response(200,content=b'xml' if request.url.path.endswith('.xml') else b'sig')
    def verify(xml,sig,ca,pin):
        assert xml.read_bytes()==b'xml' and sig.read_bytes()==b'sig';return ['trusted DS']
    monkeypatch.setattr(root_anchors,'load_cms',verify)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        dest=tmp_path/'anchors.zip';assert stage(dest,ca,pin,client)['Status']=='STAGED'
        with zipfile.ZipFile(dest) as z:assert z.read('root-anchors.p7s')==b'sig'
        with pytest.raises(FileExistsError):stage(dest,ca,pin,client)
        assert len(seen)==2
        def reject(*args):raise ValueError('bad signature')
        monkeypatch.setattr(root_anchors,'load_cms',reject)
        with pytest.raises(ValueError):stage(tmp_path/'bad.zip',ca,pin,client)
        assert not (tmp_path/'bad.zip').exists()


def test_ddr_doq_san_and_dispatch(monkeypatch):
    import datetime,ipaddress
    from types import SimpleNamespace
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    import ddr,ddr_quic
    from test_v6 import config
    key=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')]);now=datetime.datetime.now(datetime.timezone.utc)
    def certificate(ips):
        return x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]+[x509.IPAddress(ipaddress.ip_address(i)) for i in ips]),False).sign(key,hashes.SHA256())
    ddr_quic.validate_peer(SimpleNamespace(_peer_certificate=certificate(['127.0.0.1']),alpn_negotiated='doq'),'127.0.0.1','localhost')
    with pytest.raises(ValueError):ddr_quic.validate_peer(SimpleNamespace(_peer_certificate=certificate(['127.0.0.2']),alpn_negotiated='doq'),'127.0.0.1','localhost')
    monkeypatch.setattr(ddr_quic,'probe',lambda cfg,address,target,port,query:{'Status':'TEST','Query':query})
    assert ddr.verify_tls(config(),'127.0.0.1','localhost',853,'doq',query='example.com')['Status']=='TEST'


def test_doq_no_interface_fallback():
    from ddr import verify_tls
    from test_v6 import config
    result=verify_tls({**config(),'Interface':'chosen'},'127.0.0.1','localhost',853,'doq',query='example.com')
    assert result['Status']=='UNSUPPORTED'


def test_anchor_bad_pin_no_network(tmp_path):
    import httpx
    from anchor_update import stage
    ca=tmp_path/'ca';ca.write_bytes(b'untrusted')
    with httpx.Client(transport=httpx.MockTransport(lambda r:pytest.fail('network before CA verification'))) as client:
        with pytest.raises(ValueError):stage(tmp_path/'anchors.zip',ca,'0'*64,client)
    assert not (tmp_path/'anchors.zip').exists()


def test_zip_parent_aliases(tmp_path):
    import zipfile
    from release_verify import verify
    for names in [('Folder/a','folder/b'),('é/a','e\u0301/b'),('CONIN$.txt',)]:
        path=tmp_path/'test.zip'
        with zipfile.ZipFile(path,'w') as z:
            for n,t in [('check_dns.py',"VERSION = '16.7.0'"),('pyproject.toml','version = "16.7.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+n,t)
            for n in names:z.writestr('dns-checker/'+n,'x')
        with pytest.raises(ValueError):verify(path)


def test_db_audit_unique_ip_mismatch(tmp_path):
    from test_v6 import report
    from observability import Store
    from database_tools import audit
    store=Store(tmp_path/'db');r=report();r['Summary']['UniqueIPs']=2
    ident=store.put(r)
    assert audit(store.path)['Examples']==[ident]


def test_build_dependencies_in_lock_groups():
    from pathlib import Path
    project=Path('pyproject.toml').read_text(encoding='utf-8');portable=Path('.github/workflows/portable.yml').read_text(encoding='utf-8');ci=Path('.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert 'build = ["pyinstaller' in project and 'browser = ["playwright' in project
    assert 'uv run --locked --all-extras --group build pyinstaller' in portable
    assert 'uv run --locked --all-extras --group browser pytest' in ci
    assert '--with pyinstaller' not in portable and '--with playwright' not in ci


def test_signed_anchor_stage(tmp_path):
    import subprocess,shutil,hashlib,httpx,zipfile
    from anchor_update import stage
    if not shutil.which('openssl') or not subprocess.check_output(['openssl','version']).startswith(b'OpenSSL 3.'):pytest.skip('Нужен OpenSSL 3')
    xml=tmp_path/'root-anchors.xml';sig=tmp_path/'root-anchors.p7s';ca=tmp_path/'ca.pem';key=tmp_path/'key.pem'
    xml.write_text('<TrustAnchor><Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag>123</KeyTag><Algorithm>13</Algorithm><DigestType>2</DigestType><Digest>'+'ab'*32+'</Digest></KeyDigest></TrustAnchor>')
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Local Test CA','-keyout',str(key),'-out',str(ca)],check=True,capture_output=True)
    subprocess.run(['openssl','cms','-sign','-binary','-in',str(xml),'-signer',str(ca),'-inkey',str(key),'-outform','DER','-out',str(sig)],check=True,capture_output=True)
    pin=hashlib.sha256(ca.read_bytes()).hexdigest()
    def handler(request):return httpx.Response(200,content=(xml if request.url.path.endswith('.xml') else sig).read_bytes())
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        out=tmp_path/'stage.zip';assert stage(out,ca,pin,client)['Status']=='STAGED'
        with zipfile.ZipFile(out) as z:assert z.read(xml.name)==xml.read_bytes()
        xml.write_bytes(xml.read_bytes().replace(b'abab',b'cdcd',1))
        with pytest.raises(ValueError):stage(tmp_path/'tampered.zip',ca,pin,client)
        assert not (tmp_path/'tampered.zip').exists()
