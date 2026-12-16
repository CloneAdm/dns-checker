"""Регрессии накопительных релизов 17.1–18.0."""
import pytest


def test_ds_mixed_conflict():
    import dns.name,dns.message,dns.rrset,dns.dnssec,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('child.example.')
    r=dns.message.make_response(dns.message.make_query(name,'DS'));responses[name,rd.DS]=r
    a=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. NS NSEC RRSIG')
    h=dns.dnssec.nsec3_hash(name,b'',0,1)
    b=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 0 0 - {h} NS DS RRSIG')
    r.authority.extend([a,sign(a,zone),b,sign(b,zone)])
    assert chain(lambda n,k:responses[n,k],str(name),'DS',[anchor],negative=True,parent=str(zone))['Status']=='INCONCLUSIVE'


def test_mixed_nodata_conflict():
    import dns.name,dns.message,dns.rrset,dns.dnssec,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    r=dns.message.make_response(dns.message.make_query(name,'AAAA'));responses[name,rd.AAAA]=r
    a=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. A NSEC RRSIG')
    h=dns.dnssec.nsec3_hash(name,b'',0,1)
    b=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 0 0 - {h} AAAA RRSIG')
    r.authority.extend([a,sign(a,zone),b,sign(b,zone)])
    assert chain(lambda n,k:responses[n,k],str(name),'AAAA',[anchor],negative=True)['Status']=='INCONCLUSIVE'


def test_chain_question_binding():
    import dns.name,dns.rrset,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    r=add(dns.rrset.from_text(name,60,'IN','A','192.0.2.1'),zone)
    run=lambda:chain(lambda n,k:responses[n,k],str(name),'A',[anchor])
    assert run()['Status']=='VALID'
    r.question[0].name=dns.name.from_text('other.example.')
    assert run()['Status']=='INCONCLUSIVE'


def test_anchor_review(tmp_path,monkeypatch):
    import zipfile,root_anchors
    from anchor_update import review
    p=tmp_path/'a.zip'
    with zipfile.ZipFile(p,'w') as z:z.writestr('root-anchors.xml',b'xml');z.writestr('root-anchors.p7s',b'sig')
    def validate(xml,sig,ca,pin,now=None):
        assert xml.read_bytes()==b'xml' and sig.read_bytes()==b'sig';return ['DS']
    monkeypatch.setattr(root_anchors,'load_cms',validate)
    assert review(p,'ca','pin')['DS']==['DS']
    with zipfile.ZipFile(p,'a') as z:z.writestr('../evil',b'no')
    with pytest.raises(ValueError):review(p,'ca','pin')


def test_anchor_bundle_cli(monkeypatch,capsys):
    import anchor_update,trust_chain,tools_cli,check_dns as engine
    monkeypatch.setattr(anchor_update,'review',lambda *a:{'DS':['trusted']})
    monkeypatch.setattr(trust_chain,'probe',lambda cfg,engine,name,kind,anchors,*a,**kw:{'Status':'VALID','DS':anchors})
    args=['dnssec-chain','example.com','--root-bundle','unused.zip','--root-ca','ca.pem','--root-ca-sha256','pin']
    assert tools_cli.main(args,engine)==0
    assert 'trusted' in capsys.readouterr().out
    assert tools_cli.main(args+['--root-ds','conflict'],engine)==2


def test_ddr_http_bounds():
    from ddr_http import post
    with pytest.raises(ValueError,match='длина'):post(None,'localhost',443,'/dns-query',b'x'*16385,1)
    with pytest.raises(ValueError,match='длина'):post(None,'localhost',443,'/dns-query',b'x',1)


def test_leak_observation_bounds():
    from leak_lab import assess,challenge
    nonce='a'*32;zone='probe.example';name=challenge(zone,nonce)
    row={'Name':name.rstrip('.').upper(),'ResolverIP':'192.0.2.1','Type':'A'}
    assert assess(zone,nonce,[row],['192.0.2.0/24'])['Status']=='EXPECTED_SOURCES_ONLY'
    with pytest.raises(ValueError):assess(zone,nonce,[{**row,'Type':'TXT'}],[])
    with pytest.raises(ValueError):assess(zone,nonce,[row]*1001,[])


def test_release_directory_payload(tmp_path):
    import zipfile
    from release_verify import verify
    p=tmp_path/'a.zip'
    for name in ('folder/','private.pfx','history.sqlite'):
        with zipfile.ZipFile(p,'w') as z:
            for n,t in [('check_dns.py',"VERSION = '17.8.0'"),('pyproject.toml','version = "17.8.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+n,t)
            z.writestr('dns-checker/'+name,'payload')
        with pytest.raises(ValueError):verify(p)


def test_ci_preserves_existing_lock():
    from pathlib import Path
    for name in ('ci.yml','portable.yml','private-runner.yml'):
        text=(Path('.github/workflows')/name).read_text(encoding='utf-8')
        assert 'run: uv lock --check' in text
        assert 'else uv lock' not in text
        assert 'run: uv lock\n' not in text


def test_signed_anchor_bundle_compare(tmp_path):
    import hashlib,subprocess,shutil,zipfile
    from anchor_update import review,compare_candidates
    if not shutil.which('openssl') or not subprocess.check_output(['openssl','version']).startswith(b'OpenSSL 3.'):pytest.skip('Нужен OpenSSL 3')
    cert=tmp_path/'ca.pem';key=tmp_path/'key.pem';xml=tmp_path/'x.xml';sig=tmp_path/'x.der'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Local Test CA','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    pin=hashlib.sha256(cert.read_bytes()).hexdigest()
    def make(name,digest):
        xml.write_text('<TrustAnchor><Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag>123</KeyTag><Algorithm>13</Algorithm><DigestType>2</DigestType><Digest>'+digest*32+'</Digest></KeyDigest></TrustAnchor>')
        subprocess.run(['openssl','cms','-sign','-binary','-in',str(xml),'-signer',str(cert),'-inkey',str(key),'-outform','DER','-out',str(sig)],check=True,capture_output=True)
        out=tmp_path/name
        with zipfile.ZipFile(out,'w') as z:z.write(xml,'root-anchors.xml');z.write(sig,'root-anchors.p7s')
        return out
    a=make('a.zip','ab');b=make('b.zip','cd')
    assert review(a,cert,pin)['Status']=='VERIFIED'
    assert compare_candidates(a,a,cert,pin)['Status']=='UNCHANGED'
    result=compare_candidates(a,b,cert,pin);assert result['Status']=='CHANGED' and len(result['Added'])==len(result['Removed'])==1
    with pytest.raises(ValueError):review(a,cert,'0'*64)
