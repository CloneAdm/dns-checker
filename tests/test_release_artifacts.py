import hashlib
import stat
import zipfile
import pytest
import release_artifacts as artifacts

XML=b'<testsuite><testcase name="sample"/></testsuite>'


def fixture(tmp_path,name='results.xml',extra=False,mode=None):
    path=tmp_path/'report.zip'
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_DEFLATED) as z:
        item=zipfile.ZipInfo(name)
        item.compress_type=zipfile.ZIP_DEFLATED
        if mode is not None:
            item.create_system=3;item.external_attr=mode<<16
        z.writestr(item,XML)
        if extra:z.writestr('other.txt','x')
    raw=path.read_bytes()
    return path,len(raw),hashlib.sha256(raw).hexdigest()


def test_artifact_export_pins_archive_and_xml(tmp_path):
    path,size,sha=fixture(tmp_path);target=tmp_path/'report.xml'
    result=artifacts.export_junit(path,target,size,sha)
    assert target.read_bytes()==XML
    assert result['ArtifactSHA256']==sha and result['ReportSHA256']==hashlib.sha256(XML).hexdigest()


@pytest.mark.parametrize('name',['../results.xml','nested/results.xml','RESULTS.XML','results.xml/'])
def test_artifact_rejects_unexpected_member(tmp_path,name):
    path,size,sha=fixture(tmp_path,name)
    with pytest.raises(ValueError):artifacts.junit_bytes(path,size,sha)


def test_artifact_rejects_multiple_members(tmp_path):
    path,size,sha=fixture(tmp_path,extra=True)
    with pytest.raises(ValueError):artifacts.junit_bytes(path,size,sha)


def test_artifact_rejects_special_member(tmp_path):
    path,size,sha=fixture(tmp_path,mode=stat.S_IFLNK|0o777)
    with pytest.raises(ValueError):artifacts.junit_bytes(path,size,sha)


@pytest.mark.parametrize('mutation',['hash','size'])
def test_artifact_rejects_wrong_pin_before_zip_parse(tmp_path,monkeypatch,mutation):
    path,size,sha=fixture(tmp_path)
    monkeypatch.setattr(artifacts.zipfile,'ZipFile',lambda *a:pytest.fail('unverified ZIP opened'))
    with pytest.raises(ValueError):artifacts.junit_bytes(path,size+1 if mutation=='size' else size,'0'*64 if mutation=='hash' else sha)


def test_artifact_export_preserves_existing_file(tmp_path):
    path,size,sha=fixture(tmp_path);target=tmp_path/'report.xml';target.write_text('keep')
    with pytest.raises(FileExistsError):artifacts.export_junit(path,target,size,sha)
    assert target.read_text()=='keep'


def test_artifact_rejects_cancel_before_io(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):artifacts.junit_bytes(tmp_path/'missing',1,'0'*64)


def test_artifact_xml_budget(tmp_path,monkeypatch):
    path,size,sha=fixture(tmp_path);monkeypatch.setattr(artifacts,'MAX_XML',len(XML)-1)
    with pytest.raises(ValueError,match='размер'):artifacts.junit_bytes(path,size,sha)


def metadata(attempt=1,legacy=False):
    from release_gate import MATRIX
    run={'id':123,'run_attempt':attempt,'repository':{'full_name':'owner/repo','id':456},'head_sha':'a'*40,
         'head_branch':'release/44.2.0','path':'.github/workflows/ci.yml','status':'completed','conclusion':'success'}
    rows=[{'id':i,'name':f'junit-{os}-{python}'+('' if legacy else f'-attempt-{attempt}'),
           'expired':False,'digest':'sha256:'+'b'*64,'size_in_bytes':100,'workflow_run':{'id':123,'repository_id':456,'head_repository_id':456,'head_sha':'a'*40,'head_branch':'release/44.2.0'}}
          for i,(os,python) in enumerate(sorted(MATRIX),1)]
    return run,{'total_count':len(rows),'artifacts':rows}


@pytest.mark.parametrize('attempt,legacy',[(1,True),(1,False),(2,False)])
def test_artifact_plan_accepts_bound_names(attempt,legacy):
    run,listing=metadata(attempt,legacy)
    plan=artifacts.artifact_plan(run,listing,'owner/repo','a'*40,'44.2.0')
    assert len(plan)==6 and len({r['ArtifactID'] for r in plan.values()})==6


def test_artifact_plan_rejects_legacy_rerun_names():
    run,listing=metadata(2,True)
    with pytest.raises(ValueError,match='шесть'):artifacts.artifact_plan(run,listing,'owner/repo','a'*40,'44.2.0')


@pytest.mark.parametrize('field,value',[('expired',True),('digest','sha256:bad'),('size_in_bytes',True),('id',True),('workflow_run',{'id':999})])
def test_artifact_plan_rejects_invalid_metadata(field,value):
    run,listing=metadata()
    listing['artifacts'][0][field]=value
    with pytest.raises(ValueError):artifacts.artifact_plan(run,listing,'owner/repo','a'*40,'44.2.0')


def test_artifact_plan_rejects_missing_or_duplicate():
    run,listing=metadata()
    listing['artifacts'][1]=dict(listing['artifacts'][0])
    with pytest.raises(ValueError):artifacts.artifact_plan(run,listing,'owner/repo','a'*40,'44.2.0')


def test_artifact_plan_ignores_other_attempts():
    run,listing=metadata(2);_,old=metadata(1)
    listing['artifacts']+=old['artifacts'];listing['total_count']+=6
    assert all(x['Name'].endswith('-attempt-2') for x in artifacts.artifact_plan(run,listing,'owner/repo','a'*40,'44.2.0').values())


def test_artifact_plan_cancel_before_metadata():
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):artifacts.artifact_plan(None,None,None,None,None)


def portable_metadata(attempt=1,legacy=False):
    run,listing=metadata(attempt)
    source=listing['artifacts'][0]['workflow_run']
    rows=[{'id':100+i,'name':f'dns-checker-{system}-{arch}'+('' if legacy else f'-attempt-{attempt}'),'expired':False,
           'digest':'sha256:'+'b'*64,'size_in_bytes':100,'workflow_run':dict(source)}
          for i,(system,arch) in enumerate([('Linux','X64'),('Windows','X64'),('macOS','ARM64')])]
    return run,{'total_count':len(rows),'artifacts':rows}


@pytest.mark.parametrize('attempt,legacy',[(1,True),(1,False),(2,False)])
def test_portable_plan_complete(attempt,legacy):
    run,listing=portable_metadata(attempt,legacy)
    assert set(artifacts.portable_plan(run,listing,'owner/repo','a'*40,'44.2.0'))==artifacts.PORTABLE_OS


@pytest.mark.parametrize('mutation',['duplicate_os','wrong_attempt','unknown_arch','expired'])
def test_portable_plan_rejects_invalid_matrix(mutation):
    run,listing=portable_metadata(2)
    item=listing['artifacts'][0]
    if mutation=='duplicate_os':item['name']='dns-checker-Windows-ARM64-attempt-2'
    elif mutation=='wrong_attempt':item['name']='dns-checker-Linux-X64-attempt-1'
    elif mutation=='unknown_arch':item['name']='dns-checker-Linux-MIPS-attempt-2'
    else:item['expired']=True
    with pytest.raises(ValueError):artifacts.portable_plan(run,listing,'owner/repo','a'*40,'44.2.0')


def test_portable_digest_streams_exact_bytes(tmp_path):
    path=tmp_path/'binary.zip';raw=b'abc'*70000;path.write_bytes(raw)
    pin=hashlib.sha256(raw).hexdigest()
    assert artifacts.portable_digest(path,len(raw),pin)=={'Bytes':len(raw),'SHA256':pin}


@pytest.mark.parametrize('mutation',['size','hash','bool'])
def test_portable_digest_rejects_bad_pin(tmp_path,mutation):
    path=tmp_path/'binary.zip';path.write_bytes(b'x')
    size=2 if mutation=='size' else True if mutation=='bool' else 1
    pin='0'*64 if mutation=='hash' else hashlib.sha256(b'x').hexdigest()
    with pytest.raises(ValueError):artifacts.portable_digest(path,size,pin)


def test_portable_digest_cancel_before_open(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):artifacts.portable_digest(tmp_path/'missing',1,'a'*64)


def test_verify_portable_all_three(tmp_path):
    run,listing=portable_metadata()
    for item in listing['artifacts']:
        raw=item['name'].encode();(tmp_path/(item['name']+'.zip')).write_bytes(raw)
        item.update(digest='sha256:'+hashlib.sha256(raw).hexdigest(),size_in_bytes=len(raw))
    result=artifacts.verify_portable(run,listing,'owner/repo','a'*40,'44.2.0',tmp_path)
    assert result['PortableHashesVerified'] and len(result['PortableArtifacts'])==3
