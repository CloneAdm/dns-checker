"""Регрессии 19.1–20.0."""
import pytest


def test_negative_ambiguity_no_fallback():
    import dns.name,dns.message,dns.rrset,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    response=dns.message.make_response(dns.message.make_query(name,'AAAA'));responses[name,rd.AAAA]=response
    ce=dns.rrset.from_text(zone,60,'IN','NSEC','*.example. SOA NS DNSKEY NSEC RRSIG')
    wild=dns.rrset.from_text('*.example.',60,'IN','NSEC','z.example. A NSEC RRSIG')
    response.authority.extend([ce,sign(ce,zone),wild,sign(wild,zone)])
    run=lambda:chain(lambda n,k:responses[n,k],str(name),'AAAA',[anchor],negative=True)
    assert run()['Status']=='VALID_NODATA'
    bad=dns.rrset.RRset(dns.name.from_text('other.example.'),1,rd.NSEC)
    response.authority.append(bad)
    assert run()['Status']=='INCONCLUSIVE'


def test_delegation_ambiguous_rrset():
    import dns.name,dns.message,dns.rrset,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('child.example.')
    response=dns.message.make_response(dns.message.make_query(name,'DS'));responses[name,rd.DS]=response
    exact=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. NS NSEC RRSIG')
    response.authority.extend([exact,sign(exact,zone)])
    run=lambda:chain(lambda n,k:responses[n,k],str(name),'DS',[anchor],negative=True,parent=str(zone))
    assert run()['Status']=='INSECURE_DELEGATION'
    bad=dns.rrset.RRset(dns.name.from_text('another.example.'),1,rd.NSEC)
    response.authority.append(bad)
    assert run()['Status']=='INCONCLUSIVE'


def test_wildcard_other_salt_exact():
    import dns.name,dns.message,dns.rrset,dns.dnssec,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    wild=dns.rrset.from_text('*.example.',60,'IN','A','192.0.2.1')
    response=dns.message.make_response(dns.message.make_query(name,'A'));responses[name,rd.A]=response
    response.answer.extend([dns.rrset.from_text(name,60,'IN','A','192.0.2.1'),dns.rrset.from_rdata(name,60,*sign(wild,zone))])
    h=dns.dnssec.nsec3_hash(zone,b'',0,1);rr=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 0 0 - {h} SOA NS DNSKEY RRSIG')
    response.authority.extend([rr,sign(rr,zone)])
    run=lambda:chain(lambda n,k:responses[n,k],str(name),'A',[anchor])
    assert run()['Status']=='VALID'
    h=dns.dnssec.nsec3_hash(name,b'ab',0,1);rr=dns.rrset.from_text(h+'.example.',60,'IN','NSEC3',f'1 1 0 6162 {h} A RRSIG')
    response.authority.extend([rr,sign(rr,zone)])
    assert run()['Status']!='VALID'


def test_anchor_zone_plain_text(tmp_path):
    import hashlib
    from root_anchors import load
    p=tmp_path/'anchors.xml'
    p.write_text('<TrustAnchor><Zone>.<extra/></Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag>123</KeyTag><Algorithm>13</Algorithm><DigestType>2</DigestType><Digest>'+'ab'*32+'</Digest></KeyDigest></TrustAnchor>')
    with pytest.raises(ValueError,match='Zone'):load(p,hashlib.sha256(p.read_bytes()).hexdigest())


def test_compare_anchor_pins(tmp_path,monkeypatch):
    import hashlib,zipfile,root_anchors,anchor_update
    a=tmp_path/'a.zip';b=tmp_path/'b.zip'
    for p,value in [(a,'old'),(b,'new')]:
        with zipfile.ZipFile(p,'w') as z:z.writestr('root-anchors.xml',value);z.writestr('root-anchors.p7s','sig')
    monkeypatch.setattr(root_anchors,'load_cms',lambda xml,*args:[xml.read_text()])
    ha=hashlib.sha256(a.read_bytes()).hexdigest();hb=hashlib.sha256(b.read_bytes()).hexdigest()
    result=anchor_update.compare_candidates(a,b,'ca','pin',ha,hb)
    assert result['Added']==['new'] and result['Removed']==['old']
    with pytest.raises(ValueError,match='SHA256'):anchor_update.compare_candidates(a,b,'ca','pin',hb,hb)


def test_anchor_expired_budget_no_request():
    import httpx,time
    from anchor_update import fetch
    with httpx.Client(transport=httpx.MockTransport(lambda r:pytest.fail('Сеть после истечения бюджета'))) as client:
        with pytest.raises(TimeoutError):fetch(client,'root-anchors.xml',100,time.monotonic()-1)


def test_ddr_percent_encoding():
    from ddr_http import validate_path
    assert validate_path('/dns-query?name=a%20b')=='/dns-query?name=a%20b'
    for path in ('/dns%','/dns%zz','/dns%0d%0a','/dns%7f','/dns%00'):
        with pytest.raises(ValueError):validate_path(path)


def test_json_integer_limit():
    from strict_json import loads
    assert loads('9'*1024)==int('9'*1024)
    for raw in ('9'*1025,'-'+'9'*1025):
        with pytest.raises(ValueError,match='целое'):loads(raw)


def test_release_compression_and_snapshot_size(tmp_path):
    import zipfile
    from release_verify import verify
    p=tmp_path/'archive.zip'
    def make(method):
        with zipfile.ZipFile(p,'w',compression=method) as z:
            for n,text in [('check_dns.py',"VERSION = '19.9.0'"),('pyproject.toml','version = "19.9.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+n,text)
    make(zipfile.ZIP_DEFLATED);assert verify(p)['Bytes']==p.stat().st_size
    make(zipfile.ZIP_BZIP2)
    with pytest.raises(ValueError,match='сжатие'):verify(p)


def test_availability_invalid_index_unknown(tmp_path):
    from observability import Store
    from availability import summarize
    from test_v6 import report
    store=Store(tmp_path/'db');store.put(report());bad=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET successful=100000 WHERE id=?',(bad,))
    result=summarize(store,'local','default','example.com')
    assert result['Checks']=={'PASS':1,'FAIL':0,'UNKNOWN':1}
    assert result['DNSQueries']==1 and result['DNSPositivePercent']==100
