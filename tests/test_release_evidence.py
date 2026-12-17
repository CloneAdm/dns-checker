import datetime as dt
import hashlib
import json
import pytest
import release_evidence as evidence
from release_gate import MANUAL_CHECKS

REPO='owner/dns-checker';COMMIT='a'*40;VERSION='42.6.0'


def inputs(tmp_path):
    run={'id':123,'run_attempt':1,'repository':{'full_name':REPO},'head_sha':COMMIT,'head_branch':'release/'+VERSION,
         'path':'.github/workflows/ci.yml','status':'completed','conclusion':'success'}
    rows=[{'id':i,'name':name,'head_sha':COMMIT,'run_id':123,'run_attempt':1,'status':'completed','conclusion':'success'} for i,name in enumerate(sorted(evidence.EXPECTED_NAMES),1)]
    jobs={'total_count':len(rows),'jobs':rows}
    manual={'commit':COMMIT,'version':VERSION,'checked_utc':dt.datetime.now(dt.timezone.utc).isoformat(),'checks':{k:True for k in MANUAL_CHECKS}}
    for os,python in evidence.TEST_NAMES.values():
        (tmp_path/f'junit-{os}-{python}.xml').write_text('<testsuite><testcase name="sample"/></testsuite>')
    return run,jobs,manual


def saved(tmp_path,run,jobs,manual):
    paths=[tmp_path/(name+'.json') for name in ('run','jobs','manual')]
    for p,value in zip(paths,(run,jobs,manual)):p.write_text(json.dumps(value))
    return paths


def test_evidence_assemble_hashes_reports_and_portable_jobs(tmp_path,monkeypatch):
    run,jobs,manual=inputs(tmp_path)
    def verify(path,commit,pin,version,*,expected_repo):
        raw=path.read_bytes();data=json.loads(raw)
        assert hashlib.sha256(raw).hexdigest()==pin
        assert len(data['jobs'])==6 and data['schema']==2 and data['repository']==expected_repo==REPO
        assert set(data['portable_jobs'])==evidence.PORTABLE_NAMES
        for row in data['jobs']:
            report=tmp_path/f"junit-{row['os']}-{row['python']}.xml"
            assert hashlib.sha256(report.read_bytes()).hexdigest()==row['report_sha256']
        return {'Status':'EVIDENCE_CONSISTENT'}
    monkeypatch.setattr(evidence,'audit',verify)
    result=evidence.assemble(*saved(tmp_path,run,jobs,manual),tmp_path/'manifest.json',REPO,COMMIT,VERSION)
    assert len(result['PortableJobIDs'])==3 and result['RunAttempt']==1
    assert (tmp_path/'manifest.json').is_file()


@pytest.mark.parametrize('mutation',['repo','commit','branch','path','workflow','count','duplicate','attempt','portable'])
def test_evidence_rejects_mixed_or_failed_ci_metadata(tmp_path,mutation):
    run,jobs,_=inputs(tmp_path)
    if mutation=='repo':run['repository']['full_name']='other/repo'
    elif mutation=='commit':run['head_sha']='b'*40
    elif mutation=='branch':run['head_branch']='feature'
    elif mutation=='path':run['path']='other.yml'
    elif mutation=='workflow':run['conclusion']='cancelled'
    elif mutation=='count':jobs['total_count']+=1
    elif mutation=='duplicate':jobs['jobs'][1]=dict(jobs['jobs'][0])
    elif mutation=='attempt':jobs['jobs'][0]['run_attempt']=2
    elif mutation=='portable':next(x for x in jobs['jobs'] if x['name'] in evidence.PORTABLE_NAMES)['conclusion']='failure'
    with pytest.raises(ValueError):evidence.metadata(run,jobs,REPO,COMMIT,VERSION)


def test_evidence_real_audit_failure_leaves_no_manifest(tmp_path):
    run,jobs,manual=inputs(tmp_path)
    with pytest.raises(ValueError,match='Недостаточно'):
        evidence.assemble(*saved(tmp_path,run,jobs,manual),tmp_path/'manifest.json',REPO,COMMIT,VERSION)
    assert not (tmp_path/'manifest.json').exists() and not list(tmp_path.glob('.release-*'))


def test_evidence_no_overwrite(tmp_path):
    target=tmp_path/'manifest.json';target.write_text('keep')
    with pytest.raises(FileExistsError):evidence.assemble(None,None,None,target,REPO,COMMIT,VERSION)
    assert target.read_text()=='keep'


def test_evidence_assemble_schema3_roundtrip(tmp_path,monkeypatch):
    import zipfile
    import release_gate
    run,jobs,manual=inputs(tmp_path);run['repository']['id']=456
    rows=[]
    for i,(os,python) in enumerate(evidence.TEST_NAMES.values(),1):
        base=f'junit-{os}-{python}';name=base+'-attempt-1'
        xml=tmp_path/(base+'.xml');archive=tmp_path/(name+'.zip')
        with zipfile.ZipFile(archive,'w') as z:z.writestr('results.xml',xml.read_bytes())
        raw=archive.read_bytes();xml.unlink()
        rows.append({'id':i,'name':name,'expired':False,'digest':'sha256:'+hashlib.sha256(raw).hexdigest(),'size_in_bytes':len(raw),
            'workflow_run':{'id':123,'repository_id':456,'head_repository_id':456,'head_sha':COMMIT,'head_branch':'release/'+VERSION}})
    listing=tmp_path/'artifacts.json';listing.write_text(json.dumps({'total_count':6,'artifacts':rows}))
    monkeypatch.setattr(release_gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    target=tmp_path/'manifest.json'
    result=evidence.assemble(*saved(tmp_path,run,jobs,manual),target,REPO,COMMIT,VERSION,artifacts_file=listing)
    assert result['ArtifactZIPsVerified'] and json.loads(target.read_text())['schema']==3


def test_evidence_portable_requires_artifact_listing(tmp_path):
    run,jobs,manual=inputs(tmp_path)
    with pytest.raises(ValueError,match='Portable'):evidence.assemble(*saved(tmp_path,run,jobs,manual),tmp_path/'manifest.json',REPO,COMMIT,VERSION,portable=True)


def test_evidence_schema4_portable_roundtrip(tmp_path,monkeypatch):
    import zipfile
    import release_gate
    run,jobs,manual=inputs(tmp_path);run['repository']['id']=456
    rows=[]
    source={'id':123,'repository_id':456,'head_repository_id':456,'head_sha':COMMIT,'head_branch':'release/'+VERSION}
    for i,(os,python) in enumerate(evidence.TEST_NAMES.values(),1):
        base=f'junit-{os}-{python}';name=base+'-attempt-1';archive=tmp_path/(name+'.zip')
        with zipfile.ZipFile(archive,'w') as z:z.writestr('results.xml',(tmp_path/(base+'.xml')).read_bytes())
        raw=archive.read_bytes()
        rows.append({'id':i,'name':name,'expired':False,'digest':'sha256:'+hashlib.sha256(raw).hexdigest(),'size_in_bytes':len(raw),'workflow_run':source})
    for i,(system,arch) in enumerate([('Linux','X64'),('Windows','X64'),('macOS','ARM64')],101):
        name=f'dns-checker-{system}-{arch}-attempt-1';raw=name.encode();(tmp_path/(name+'.zip')).write_bytes(raw)
        rows.append({'id':i,'name':name,'expired':False,'digest':'sha256:'+hashlib.sha256(raw).hexdigest(),'size_in_bytes':len(raw),'workflow_run':source})
    listing=tmp_path/'artifacts.json';listing.write_text(json.dumps({'total_count':9,'artifacts':rows}))
    monkeypatch.setattr(release_gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    target=tmp_path/'manifest.json'
    result=evidence.assemble(*saved(tmp_path,run,jobs,manual),target,REPO,COMMIT,VERSION,artifacts_file=listing,portable=True)
    assert result['PortableHashesVerified'] and json.loads(target.read_text())['schema']==4



@pytest.mark.parametrize('mutation',['commit','version','check','future','timezone'])
def test_evidence_manual_preflight_before_report_access(tmp_path,monkeypatch,mutation):
    run,jobs,manual=inputs(tmp_path)
    if mutation=='commit':manual['commit']='b'*40
    elif mutation=='version':manual['version']='42.7.0'
    elif mutation=='check':manual['checks']['resize']=False
    elif mutation=='future':manual['checked_utc']=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=1)).isoformat()
    elif mutation=='timezone':manual['checked_utc']='2026-01-01T00:00:00'
    paths=saved(tmp_path,run,jobs,manual)
    original=evidence.read_bounded_file
    def guarded(path,*args,**kwargs):
        assert path.suffix not in ('.xml','.zip'), 'manual preflight reached report'
        return original(path,*args,**kwargs)
    monkeypatch.setattr(evidence,'read_bounded_file',guarded)
    target=tmp_path/'manifest.json'
    with pytest.raises(ValueError):
        evidence.assemble(*paths,target,REPO,COMMIT,VERSION)
    assert not target.exists()



def test_evidence_archive_preflight_before_decompression(tmp_path,monkeypatch):
    import release_artifacts
    run,jobs,manual=inputs(tmp_path)
    listing=tmp_path/'artifacts.json';listing.write_text('{}',encoding='utf-8')
    pin={'Name':'absent','ArtifactID':1,'Bytes':1,'SHA256':'a'*64}
    monkeypatch.setattr(release_artifacts,'artifact_plan',lambda *a:{'a':pin})
    monkeypatch.setattr(release_artifacts,'junit_bytes',lambda *a:pytest.fail('missing archive reached decompression'))
    target=tmp_path/'manifest.json'
    with pytest.raises(ValueError,match='ZIP'):
        evidence.assemble(*saved(tmp_path,run,jobs,manual),target,REPO,COMMIT,VERSION,artifacts_file=listing)
    assert not target.exists()
