"""Регрессии накопительных релизов 18.1–19.0."""
import pytest


def test_strict_response_match():
    import dns.message,dns.rcode,dns.flags
    from dns_response import matches
    q=dns.message.make_query('example.com','A');r=dns.message.make_response(q)
    assert matches(q,r)
    r.set_rcode(dns.rcode.SERVFAIL);assert matches(q,r)
    r.question.clear();assert q.is_response(r) and not matches(q,r)
    r=dns.message.make_response(q);r.flags|=dns.flags.TC;assert not matches(q,r)


def test_anchor_hash_and_length(tmp_path,monkeypatch):
    import anchor_update,root_anchors,hashlib,httpx,time
    ca=tmp_path/'ca';ca.write_bytes(b'ca');pin=hashlib.sha256(b'ca').hexdigest()
    monkeypatch.setattr(root_anchors,'load_cms',lambda *args:['DS'])
    with httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(200,content=b'payload'))) as c:
        p=tmp_path/'bundle.zip';s=anchor_update.stage(p,ca,pin,c);r=anchor_update.review(p,ca,pin)
        assert s['SHA256']==r['SHA256']==hashlib.sha256(p.read_bytes()).hexdigest()
        assert s['XMLSHA256']==r['XMLSHA256']
    with httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(200,headers={'Content-Length':'99999'},content=b'a'))) as c:
        with pytest.raises(ValueError):anchor_update.fetch(c,'root-anchors.xml',100,time.monotonic()+1)


def test_anchor_approved_bundle_pin(tmp_path,monkeypatch):
    import hashlib,zipfile,root_anchors
    from anchor_update import review
    p=tmp_path/'bundle.zip'
    with zipfile.ZipFile(p,'w') as z:z.writestr('root-anchors.xml','xml');z.writestr('root-anchors.p7s','sig')
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:['DS'])
    assert review(p,'ca','pin',hashlib.sha256(p.read_bytes()).hexdigest())['DS']==['DS']
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('CMS before pin verification'))
    with pytest.raises(ValueError,match='SHA256'):review(p,'ca','pin','0'*64)


def test_anchor_xml_strict_fields(tmp_path):
    import hashlib,datetime as dt
    from root_anchors import load
    p=tmp_path/'a.xml'
    xml='<TrustAnchor><Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"{extra}><KeyTag>123</KeyTag><Algorithm>13</Algorithm><DigestType>2</DigestType><Digest>{digest}</Digest></KeyDigest></TrustAnchor>'
    now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    for extra,digest in [(' validUntil=""','ab'*32),('','ab'*32+'<x/>'),('','ab'*31+'zz')]:
        p.write_text(xml.format(extra=extra,digest=digest));pin=hashlib.sha256(p.read_bytes()).hexdigest()
        with pytest.raises(ValueError):load(p,pin,now)


def test_optout_cannot_bypass_exact_other_salt():
    import dns.name,dns.message,dns.rrset,dns.dnssec,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from trust_chain import chain
    zone,responses,sign,_,anchor=signed_fixture();name=dns.name.from_text('child.example.')
    r=dns.message.make_response(dns.message.make_query(name,'DS'));responses[name,rd.DS]=r
    h=dns.dnssec.nsec3_hash(zone,b'',0,1);rr=dns.rrset.from_text(h+'.'+str(zone),60,'IN','NSEC3',f'1 1 0 - {h} SOA NS DNSKEY RRSIG')
    r.authority.extend([rr,sign(rr,zone)])
    run=lambda:chain(lambda n,k:responses[n,k],str(name),'DS',[anchor],negative=True,parent=str(zone))
    assert run()['Status']=='OPTOUT_POSSIBLE'
    x=dns.dnssec.nsec3_hash(name,b'\xab',0,1);exact=dns.rrset.from_text(x+'.'+str(zone),60,'IN','NSEC3',f'1 0 0 ab {x} NS DS RRSIG')
    r.authority.extend([exact,sign(exact,zone)])
    assert run()['Status']=='INCONCLUSIVE'


def test_schedule_save_failure_cleanup(tmp_path,monkeypatch):
    import scheduler,check_dns as engine
    p=tmp_path/'schedule.json';p.write_text('previous')
    jobs=[{'name':'test','domain':'example.com','interval':30}]
    def fail(obj,handle,**kwargs):handle.write('partial');raise OSError('disk error')
    monkeypatch.setattr(scheduler.json,'dump',fail)
    with pytest.raises(OSError):scheduler.save(p,jobs,engine)
    assert p.read_text()=='previous' and list(tmp_path.iterdir())==[p]


def test_web_schedule_bounded_read(tmp_path,monkeypatch):
    import web_schedule,check_dns as engine
    from pathlib import Path
    p=tmp_path/'schedule.json';p.write_bytes(b'x'*100001)
    monkeypatch.setattr(Path,'read_bytes',lambda *a:pytest.fail('unbounded read'))
    with pytest.raises(ValueError,match='большое'):web_schedule.read(p,engine)
    p.unlink();assert web_schedule.read(p,engine)['Jobs']==[]


def test_duplicate_uuid_corrupt_json(tmp_path):
    import json
    from observability import Store
    from test_v6 import report
    s=Store(tmp_path/'history.sqlite3');r=report();ident=s.put(r)
    raw='{"Summary":{},'+json.dumps(r)[1:]
    with s.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',(raw,ident))
    with pytest.raises(ValueError,match='повреждённым'):s.put(r,run_id=ident)
    assert len(s.list())==1


def test_release_reject_local_build_and_database(tmp_path):
    import zipfile
    from release_verify import verify
    p=tmp_path/'bad.zip'
    for extra in ('.tools/uv','__pycache__/a.pyc','backup.db','dist/bin','state.schedule.lock'):
        with zipfile.ZipFile(p,'w') as z:
            for n,t in [('check_dns.py',"VERSION = '18.9.0'"),('pyproject.toml','version = "18.9.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+n,t)
            z.writestr('dns-checker/'+extra,'private')
        with pytest.raises(ValueError):verify(p)


def test_release_collection_manifest(tmp_path):
    import hashlib,json,zipfile
    from release_collection import check
    p=tmp_path/'dns-checker-public-v19.0.0.zip'
    with zipfile.ZipFile(p,'w') as z:
        for n,t in [('check_dns.py',"VERSION = '19.0.0'"),('pyproject.toml','version = "19.0.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+n,t)
    row={'version':'19.0.0','archive':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
    m=tmp_path/'manifest.json';data={'base':'18.9.0','latest':'19.0.0','releases':[row]};m.write_text(json.dumps(data))
    assert check(m)['Verified']==1
    row['sha256']='0'*64;m.write_text(json.dumps(data))
    with pytest.raises(ValueError):check(m)

@pytest.mark.parametrize('collection',[False,True])
def test_release_verification_cancel_before_io(tmp_path,collection):
    import threading
    from cancellation import scope,Cancelled
    from release_collection import check
    from release_verify import verify
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        (check if collection else verify)(tmp_path/'missing')


@pytest.mark.parametrize('size',[0,10,11])
def test_release_read_bounded_exact_limit(tmp_path,size):
    from release_verify import read_bounded_file
    p=tmp_path/'data';p.write_bytes(b'x'*size)
    if size>10:
        with pytest.raises(ValueError,match='размер'):read_bounded_file(p,10)
    else:assert read_bounded_file(p,10)==b'x'*size


def test_release_read_directory_refused(tmp_path):
    from release_verify import read_bounded_file
    with pytest.raises(ValueError,match='обычный файл'):read_bounded_file(tmp_path,100)


@pytest.mark.parametrize('field',[0,1,2,3],ids=['device','inode','size','mtime'])
def test_release_read_detects_changed_file(tmp_path,monkeypatch,field):
    import release_verify as r
    p=tmp_path/'data';p.write_bytes(b'abc')
    original=r.file_signature;calls=[]
    def changed(info):
        value=original(info);calls.append(value)
        # Mutate a portable numeric field, not optional POSIX ctime.
        if len(calls)<3:return value
        changed_value=list(value);changed_value[field]+=1
        return tuple(changed_value)
    monkeypatch.setattr(r,'file_signature',changed)
    with pytest.raises(ValueError,match='изменился'):r.read_bounded_file(p,10)


def test_release_read_checks_cancellation_between_chunks(tmp_path,monkeypatch):
    import cancellation
    from release_verify import read_bounded_file
    p=tmp_path/'data';p.write_bytes(b'x'*200000)
    calls=[]
    def checkpoint():
        calls.append(1)
        if len(calls)==3:raise cancellation.Cancelled('stopped')
    monkeypatch.setattr(cancellation,'checkpoint',checkpoint)
    with pytest.raises(cancellation.Cancelled):read_bounded_file(p,200000)
    assert len(calls)==3


def collection_fixture(tmp_path):
    import json
    row={'version':'40.7.0','archive':'dns-checker-public-v40.7.0.zip','sha256':'a'*64,'bytes':2}
    p=tmp_path/'manifest.json'
    p.write_text(json.dumps({'base':'40.6.0','latest':'40.7.0','releases':[row]}))
    return p,row


def test_collection_total_budget_before_archive(tmp_path,monkeypatch):
    import release_collection as r
    p,row=collection_fixture(tmp_path)
    monkeypatch.setattr(r,'MAX_COLLECTION_BYTES',1)
    monkeypatch.setattr(r,'verify',lambda *a:pytest.fail('archive opened before budget check'))
    with pytest.raises(ValueError,match='суммарный размер'):r.check(p)


def test_collection_checks_final_hash_and_total(tmp_path,monkeypatch):
    import release_collection as r
    p,row=collection_fixture(tmp_path)
    result={'Version':row['version'],'Bytes':2,'SHA256':'b'*64}
    monkeypatch.setattr(r,'verify',lambda *a:result)
    with pytest.raises(ValueError,match='не соответствует'):r.check(p)
    result['SHA256']='a'*64
    assert r.check(p)['TotalBytes']==2


def test_collection_cancel_after_last_archive(tmp_path,monkeypatch):
    import threading,release_collection as r
    from cancellation import scope,Cancelled
    p,row=collection_fixture(tmp_path);stop=threading.Event()
    def verified(*args):
        stop.set()
        return {'Version':row['version'],'Bytes':2,'SHA256':'a'*64}
    monkeypatch.setattr(r,'verify',verified)
    with scope(stop),pytest.raises(Cancelled):r.check(p)


@pytest.mark.parametrize('method,size',[(0,0),(0,200000),(8,0),(8,200000)])
def test_release_exact_member_valid(method,size):
    import zipfile,zlib
    from release_verify import check_member
    data=b'x'*size
    if method==8:
        compressor=zlib.compressobj(wbits=-15)
        raw=compressor.compress(data)+compressor.flush()
    else:raw=data
    item=zipfile.ZipInfo('data');item.compress_type=method
    item.compress_size=len(raw);item.file_size=len(data);item.CRC=zlib.crc32(data)
    check_member(raw,item,0,len(raw))


@pytest.mark.parametrize('mutation',['trailing','truncated','small','large','crc','stored'])
def test_release_exact_member_rejects_invalid(mutation):
    import zipfile,zlib
    from release_verify import check_member
    data=b'x'*200000
    c=zlib.compressobj(wbits=-15);raw=c.compress(data)+c.flush()
    item=zipfile.ZipInfo('data');item.compress_type=8;item.file_size=len(data);item.CRC=zlib.crc32(data)
    if mutation=='trailing':raw+=b'garbage'
    elif mutation=='truncated':raw=raw[:-1]
    elif mutation=='small':item.file_size=1
    elif mutation=='large':item.file_size+=1
    elif mutation=='crc':item.CRC^=1
    elif mutation=='stored':item.compress_type=0
    item.compress_size=len(raw)
    with pytest.raises(ValueError):check_member(raw,item,0,len(raw))
