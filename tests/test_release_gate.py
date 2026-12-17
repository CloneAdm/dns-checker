import datetime as dt
import hashlib
import json
import pytest
import release_gate as gate

COMMIT='a'*40
VERSION='42.2.0'


def fixture(tmp_path):
    jobs=[]
    for index,(os,python) in enumerate(sorted(gate.MATRIX),1):
        xml=b'<testsuite><testcase name="sample"/></testsuite>'
        name=f'junit-{os}-{python}.xml'
        (tmp_path/name).write_bytes(xml)
        jobs.append({'os':os,'python':python,'job_id':index,'conclusion':'success','report_sha256':hashlib.sha256(xml).hexdigest()})
    data={'schema':1,'version':VERSION,'commit':COMMIT,'run_id':123,'workflow_conclusion':'success','jobs':jobs,
          'manual_windows':{'commit':COMMIT,'version':VERSION,'checked_utc':dt.datetime.now(dt.timezone.utc).isoformat().replace('+00:00','Z'),'checks':{k:True for k in gate.MANUAL_CHECKS}}}
    return tmp_path/'manifest.json',data


def write(path,data):
    raw=json.dumps(data).encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def test_release_gate_complete_matrix(tmp_path,monkeypatch):
    path,data=fixture(tmp_path)
    calls=[]
    def verify(path,platform):
        calls.append(platform)
        assert path.read_bytes().startswith(b'<testsuite>')
        return {'platform':platform,'total':900,'passed':900,'allowed_skips':[],'inventory_sha256':'c'*64}
    monkeypatch.setattr(gate,'verify',verify)
    result=gate.audit(path,COMMIT,write(path,data),VERSION)
    assert result['Status']=='EVIDENCE_CONSISTENT' and len(result['Jobs'])==6
    assert sorted(calls)==['darwin','darwin','linux','linux','win32','win32']


@pytest.mark.parametrize('mutation',['duplicate','failed','missing','wrong_commit','manual','job_id','workflow'])
def test_release_gate_preflight_rejects_incomplete_evidence(tmp_path,monkeypatch,mutation):
    path,data=fixture(tmp_path)
    if mutation=='duplicate':data['jobs'][1]=dict(data['jobs'][0])
    elif mutation=='failed':data['jobs'][0]['conclusion']='failure'
    elif mutation=='missing':data['jobs'].pop()
    elif mutation=='wrong_commit':data['commit']='b'*40
    elif mutation=='manual':data['manual_windows']['checks']['resize']=False
    elif mutation=='job_id':data['jobs'][0]['job_id']=True
    elif mutation=='workflow':data['workflow_conclusion']='cancelled'
    monkeypatch.setattr(gate,'verify',lambda *a:pytest.fail('invalid preflight reached JUnit'))
    with pytest.raises(ValueError):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_wrong_manifest_hash(tmp_path):
    path,data=fixture(tmp_path);write(path,data)
    with pytest.raises(ValueError,match='SHA256 манифеста'):gate.audit(path,COMMIT,'b'*64,VERSION)


def test_release_gate_tampered_report(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);row=data['jobs'][0]
    (tmp_path/f"junit-{row['os']}-{row['python']}.xml").write_bytes(b'tampered')
    monkeypatch.setattr(gate,'verify',lambda *a:pytest.fail('tampered report parsed'))
    with pytest.raises(ValueError,match='SHA256 JUnit'):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_real_policy_rejects_tiny_junit(tmp_path):
    path,data=fixture(tmp_path)
    with pytest.raises(ValueError,match='Недостаточно'):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_cancel_before_access(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):gate.audit(tmp_path/'missing',COMMIT,'b'*64,VERSION)


@pytest.mark.parametrize('stamp',['2026-01-01T12:00:00Z','2026-01-01T15:00:00+03:00','2026-01-01T12:00:00+00:00'])
def test_release_gate_normalizes_timestamp(stamp):
    assert gate.utc_time(stamp)=='2026-01-01T12:00:00+00:00'


@pytest.mark.parametrize('stamp',['2026-01-01','2026-01-01T12:00:00','2026-01-01 12:00:00Z',True])
def test_release_gate_rejects_ambiguous_timestamp(stamp):
    with pytest.raises(ValueError):gate.utc_time(stamp)


def test_release_gate_future_manual_before_reports(tmp_path,monkeypatch):
    path,data=fixture(tmp_path)
    now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    data['manual_windows']['checked_utc']='2026-01-01T00:06:00Z'
    monkeypatch.setattr(gate,'verify',lambda *a:pytest.fail('future evidence reached JUnit'))
    with pytest.raises(ValueError,match='будущим'):gate.audit(path,COMMIT,write(path,data),VERSION,now=now)



@pytest.mark.parametrize('count',['+1','01',' 1','-1','1.0'])
def test_junit_rejects_ambiguous_counters(tmp_path,count):
    from ci_require_tests import check
    path=tmp_path/'result.xml'
    path.write_text(f'<testsuite tests="{count}"><testcase name="a"/></testsuite>')
    with pytest.raises(ValueError,match='счётчик'):check(path,[])


def test_junit_namespaced_hidden_outcome(tmp_path):
    from ci_require_tests import check
    path=tmp_path/'result.xml'
    path.write_text('<testsuite xmlns:x="urn:x"><testcase name="a"><system-out><x:failure/></system-out></testcase></testsuite>')
    with pytest.raises(ValueError,match='JUnit'):check(path,[])


def test_junit_rejects_deep_xml(tmp_path):
    from ci_require_tests import check
    path=tmp_path/'result.xml'
    path.write_text('<testsuite><testcase name="a"><system-out>'+'<x>'*40+'</x>'*40+'</system-out></testcase></testsuite>')
    with pytest.raises(ValueError,match='структура'):check(path,[])


def test_junit_cancel_before_read(tmp_path):
    from ci_require_tests import check
    from cancellation import scope,Cancelled
    import threading
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):check(tmp_path/'missing',[])


def test_release_gate_required_names_match_workflow():
    import shlex
    from ci_skip_policy import required_names
    workflow=(gate.ROOT/'.github/workflows/ci.yml').read_text(encoding='utf-8')
    lines=[shlex.split(line.split('results.xml ',1)[1].split(' --',1)[0]) for line in workflow.splitlines() if 'python ci_require_tests.py results.xml ' in line]
    assert len(lines)==3
    common=set(lines[0]+lines[1])
    assert set(required_names('win32'))==set(required_names('darwin'))==common
    assert set(required_names('linux'))==common|set(lines[2])


@pytest.mark.parametrize('platform',['linux','win32','darwin'])
def test_release_gate_rejects_large_junit_missing_named_regression(tmp_path,platform):
    from ci_skip_policy import required_names,verify,MINIMUM_TESTS
    names=list(required_names(platform));missing=names.pop()
    path=tmp_path/'results.xml'
    import xml.etree.ElementTree as ET
    root=ET.Element('testsuite')
    for name in names+[f'filler_{n}' for n in range(max(0,MINIMUM_TESTS-len(names)))]:
        ET.SubElement(root,'testcase',name=name)
    ET.ElementTree(root).write(path,encoding='utf-8')
    with pytest.raises(ValueError,match=missing.replace('[',r'\[').replace(']',r'\]')):
        verify(path,platform,require_critical=True)


def test_release_gate_calls_critical_policy(monkeypatch,tmp_path):
    calls=[]
    def fake(path,platform,**kwargs):
        calls.append((platform,kwargs))
        return {'platform':platform}
    monkeypatch.setattr(gate,'verify_policy',fake)
    assert gate.verify(tmp_path/'report.xml','linux')=={'platform':'linux'}
    assert calls==[('linux',{'require_critical':True})]


@pytest.mark.parametrize('digits',['1','12','1234','12345'])
def test_release_gate_fractional_timestamp_compatible(digits):
    assert gate.utc_time('2026-01-01T00:00:00.'+digits+'Z')=='2026-01-01T00:00:00.'+digits.ljust(6,'0')+'+00:00'


def schema2(data):
    data.update(schema=2,repository='owner/dns-checker',run_attempt=1,
                portable_jobs={name:100+i for i,name in enumerate(sorted(gate.PORTABLE_NAMES))})
    return data


def test_release_gate_schema2_preserves_portable_jobs(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);schema2(data)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    result=gate.audit(path,COMMIT,write(path,data),VERSION,expected_repo='owner/dns-checker')
    assert result['EvidenceSchema']==2 and result['RunAttempt']==1 and result['PortableEvidence']=='INCLUDED'
    assert result['PortableJobIDs']==data['portable_jobs']


@pytest.mark.parametrize('mutation',['repo','attempt','missing','duplicate','cross_job','extra'])
def test_release_gate_schema2_preflight(tmp_path,monkeypatch,mutation):
    path,data=fixture(tmp_path);schema2(data)
    ids=data['portable_jobs'];keys=list(ids)
    if mutation=='repo':data['repository']='other/repo'
    elif mutation=='attempt':data['run_attempt']=True
    elif mutation=='missing':ids.pop(keys[0])
    elif mutation=='duplicate':ids[keys[0]]=ids[keys[1]]
    elif mutation=='cross_job':ids[keys[0]]=data['jobs'][0]['job_id']
    elif mutation=='extra':ids['unexpected']=999
    monkeypatch.setattr(gate,'verify',lambda *args:pytest.fail('bad schema 2 reached reports'))
    with pytest.raises(ValueError):gate.audit(path,COMMIT,write(path,data),VERSION,expected_repo='owner/dns-checker')


def test_release_gate_legacy_does_not_claim_portable_evidence(tmp_path,monkeypatch):
    path,data=fixture(tmp_path)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    result=gate.audit(path,COMMIT,write(path,data),VERSION)
    assert result['PortableEvidence']=='NOT_INCLUDED' and result['Repository'] is None
    with pytest.raises(ValueError,match='Репозиторий'):gate.audit(path,COMMIT,write(path,data),VERSION,expected_repo='owner/dns-checker')


def test_ci_policy_cli_enforces_named_regressions(monkeypatch,tmp_path,capsys):
    import sys
    import ci_skip_policy as policy
    seen=[]
    def verify(path,**kwargs):
        seen.append((path,kwargs));return {'passed':1}
    monkeypatch.setattr(policy,'verify',verify)
    monkeypatch.setattr(sys,'argv',['ci_skip_policy.py',str(tmp_path/'results.xml')])
    policy.main()
    assert seen==[(tmp_path/'results.xml',{'require_critical':True})]


def test_ci_policy_missing_critical_fails_even_with_enough_tests(tmp_path):
    from ci_skip_policy import verify
    xml=tmp_path/'results.xml'
    xml.write_text('<testsuite tests="2"><testcase classname="x" name="a"/><testcase classname="x" name="b"/></testsuite>',encoding='utf-8')
    assert verify(xml,'linux',minimum=2)['passed']==2
    with pytest.raises(ValueError):verify(xml,'linux',minimum=2,require_critical=True)


def test_ci_policy_guards_new_dns_and_snapshot_fixes():
    from ci_skip_policy import required_names
    expected=["test_assessment_divergent_ips","test_assessment_missing_resolver_is_inconclusive","test_assessment_same_resolver_conflict_is_inconclusive","test_assessment_matching_resolvers_with_timeout_is_inconclusive","test_assessment_complete_matching_resolvers_is_good","test_snapshot_windows_ctime_api_disagreement","test_snapshot_windows_still_detects_mtime_and_identity_changes","test_groups_complete_observed_cohort_is_same","test_groups_single_uncompared_family_prevents_full_agreement"]
    for platform in ('linux','win32','darwin'):
        assert set(expected)<=set(required_names(platform))


@pytest.mark.parametrize('name',[' a','a ','a&#10;b','a'*4097])
def test_junit_rejects_noncanonical_identity(tmp_path,name):
    from ci_require_tests import check
    path=tmp_path/'r.xml';path.write_text(f'<testsuite><testcase name="{name}"/></testsuite>')
    with pytest.raises(ValueError,match='идентификатор'):check(path,[])


def test_junit_dotted_skip_identity_collision(tmp_path):
    from ci_require_tests import check
    path=tmp_path/'r.xml';path.write_text('<testsuite><testcase classname="a.b" name="c"/><testcase classname="a" name="b.c"/></testsuite>')
    with pytest.raises(ValueError,match='Коллизия'):check(path,[])


def test_junit_inventory_digest_order_and_prefix_independent(tmp_path):
    from ci_require_tests import check
    path=tmp_path/'r.xml'
    def run(rows):
        path.write_text('<testsuite>'+''.join(rows)+'</testsuite>')
        return check(path,[],details=True)['inventory_sha256']
    a='<testcase classname="tests.mod" name="a"/>'
    b='<testcase classname="mod" name="b"/>'
    assert run([a,b])==run([b,a.replace('tests.mod','mod')])
    assert run([a,b])!=run([a,b.replace('name="b"','name="c"')])


def test_release_gate_inventory_mismatch_same_os(tmp_path,monkeypatch):
    path,data=fixture(tmp_path)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':('c' if '3.10' in p.name else 'd')*64})
    with pytest.raises(ValueError,match='Наборы тестов'):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_inventory_difference_between_os_reported(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);hashes={'win32':'c'*64,'linux':'d'*64,'darwin':'e'*64}
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':hashes[platform]})
    result=gate.audit(path,COMMIT,write(path,data),VERSION)
    assert not result['CrossPlatformInventoryEqual'] and len(result['TestInventories'])==3


def test_release_gate_requires_test_inventory_digest(tmp_path,monkeypatch):
    path,data=fixture(tmp_path)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform})
    with pytest.raises(ValueError,match='хеш'):gate.audit(path,COMMIT,write(path,data),VERSION)


def schema3(path,data):
    import zipfile
    schema2(data);data['schema']=3;data['artifacts']={}
    for i,row in enumerate(data['jobs'],1):
        base=f"junit-{row['os']}-{row['python']}";xml=path.parent/(base+'.xml')
        name=base+'-attempt-1';archive=path.parent/(name+'.zip')
        with zipfile.ZipFile(archive,'w') as z:z.writestr('results.xml',xml.read_bytes())
        raw=archive.read_bytes();xml.unlink()
        data['artifacts'][base]={'Name':name,'ArtifactID':i,'Bytes':len(raw),'SHA256':hashlib.sha256(raw).hexdigest()}
    return data


def test_release_gate_schema3_reads_verified_zip_not_xml(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);schema3(path,data)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    result=gate.audit(path,COMMIT,write(path,data),VERSION,require_artifacts=True)
    assert result['ArtifactZIPsVerified'] and result['EvidenceSchema']==3


@pytest.mark.parametrize('mutation',['name','id','size','missing'])
def test_release_gate_schema3_preflight(tmp_path,monkeypatch,mutation):
    path,data=fixture(tmp_path);schema3(path,data)
    rows=data['artifacts'];a,b=list(rows)[:2]
    if mutation=='name':rows[a]['Name']='../other'
    elif mutation=='id':rows[a]['ArtifactID']=rows[b]['ArtifactID']
    elif mutation=='size':rows[a]['Bytes']=True
    elif mutation=='missing':rows.pop(a)
    monkeypatch.setattr(gate,'verify',lambda *a:pytest.fail('invalid ZIP metadata reached JUnit'))
    with pytest.raises(ValueError):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_schema3_rejects_tampered_zip(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);schema3(path,data)
    row=next(iter(data['artifacts'].values()));row['SHA256']='0'*64
    monkeypatch.setattr(gate,'verify',lambda *a:pytest.fail('tampered ZIP reached JUnit'))
    with pytest.raises(ValueError,match='SHA256'):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_requires_artifact_schema(tmp_path):
    path,data=fixture(tmp_path);schema2(data)
    with pytest.raises(ValueError,match='ZIP'):gate.audit(path,COMMIT,write(path,data),VERSION,require_artifacts=True)


def schema4(path,data):
    schema3(path,data);data['schema']=4;data['portable_artifacts']={}
    for i,(system,arch) in enumerate([('Linux','X64'),('Windows','X64'),('macOS','ARM64')],101):
        name=f'dns-checker-{system}-{arch}-attempt-1';raw=name.encode()
        (path.parent/(name+'.zip')).write_bytes(raw)
        data['portable_artifacts'][system]={'Name':name,'ArtifactID':i,'Bytes':len(raw),'SHA256':hashlib.sha256(raw).hexdigest()}
    return data


def test_release_gate_schema4_all_nine_pins(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);schema4(path,data)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    result=gate.audit(path,COMMIT,write(path,data),VERSION,require_artifacts=True,require_portable=True)
    assert result['ArtifactZIPsVerified'] and result['PortableHashesVerified'] and len(result['PortableArtifacts'])==3


@pytest.mark.parametrize('mutation',['os','name','duplicate','size'])
def test_release_gate_schema4_preflights_portable(tmp_path,monkeypatch,mutation):
    path,data=fixture(tmp_path);schema4(path,data);rows=data['portable_artifacts']
    if mutation=='os':rows.pop('Linux')
    elif mutation=='name':rows['Linux']['Name']='../wrong'
    elif mutation=='duplicate':rows['Linux']['ArtifactID']=next(iter(data['artifacts'].values()))['ArtifactID']
    else:rows['Linux']['Bytes']=True
    monkeypatch.setattr(gate,'verify',lambda *a:pytest.fail('invalid portable metadata reached JUnit'))
    with pytest.raises(ValueError):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_schema4_rejects_tampered_portable(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);schema4(path,data)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    data['portable_artifacts']['Linux']['SHA256']='0'*64
    with pytest.raises(ValueError,match='SHA256 portable'):gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_gate_schema3_cannot_claim_verified_portable(tmp_path,monkeypatch):
    path,data=fixture(tmp_path);schema3(path,data)
    monkeypatch.setattr(gate,'verify',lambda p,platform:{'platform':platform,'inventory_sha256':'c'*64})
    assert not gate.audit(path,COMMIT,write(path,data),VERSION)['PortableHashesVerified']
    with pytest.raises(ValueError,match='portable ZIP'):gate.audit(path,COMMIT,write(path,data),VERSION,require_portable=True)


def test_ci_policy_default_matches_declared_minimum():
    import inspect
    import ci_skip_policy as policy
    assert inspect.signature(policy.verify).parameters['minimum'].default==policy.MINIMUM_TESTS
    assert policy.MINIMUM_TESTS>=1051


def test_ci_policy_exact_floor_succeeds_and_underflow_rejected(tmp_path):
    import xml.etree.ElementTree as ET
    from ci_skip_policy import MINIMUM_TESTS,required_names,verify
    names=list(required_names('linux'))
    root=ET.Element('testsuite')
    for name in names+[f'filler_{i}' for i in range(MINIMUM_TESTS-len(names))]:
        ET.SubElement(root,'testcase',name=name)
    path=tmp_path/'results.xml';ET.ElementTree(root).write(path,encoding='utf-8')
    assert verify(path,'linux',require_critical=True)['passed']==MINIMUM_TESTS
    root.remove(root[-1]);ET.ElementTree(root).write(path,encoding='utf-8')
    with pytest.raises(ValueError,match='Недостаточно'):verify(path,'linux',require_critical=True)



@pytest.mark.parametrize('kind',['missing','size','directory'])
def test_release_gate_preflights_all_archives_before_junit(tmp_path,monkeypatch,kind):
    import release_artifacts
    path,data=fixture(tmp_path);schema4(path,data)
    row=data['portable_artifacts']['Windows']
    archive=tmp_path/(row['Name']+'.zip')
    if kind=='missing':archive.unlink()
    elif kind=='size':archive.write_bytes(archive.read_bytes()+b'x')
    else:
        archive.unlink()
        archive.mkdir()
    monkeypatch.setattr(release_artifacts,'junit_bytes',lambda *a:pytest.fail('invalid archive set reached decompression'))
    with pytest.raises(ValueError,match='ZIP'):
        gate.audit(path,COMMIT,write(path,data),VERSION)


def test_release_archive_preflight_rejects_cross_group_id_before_io(tmp_path):
    row={'Name':'absent','ArtifactID':1,'Bytes':1}
    with pytest.raises(ValueError,match='ID'):
        gate.preflight_archive_files(tmp_path,{'a':row},{'b':dict(row)})


def test_release_archive_preflight_cancel_before_io(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        gate.preflight_archive_files(tmp_path,{}, {})


@pytest.mark.parametrize('markup',[
    '<testsuite><testcase name="a"/><unknown/></testsuite>',
    '<testsuite><testcase name="a"><system-out><unknown/></system-out></testcase></testsuite>',
    '<testsuite><testcase name="a"><properties><unknown/></properties></testcase></testsuite>',
    '<testsuite><testcase name="a"><properties><property name="p"><unknown/></property></properties></testcase></testsuite>'])
def test_junit_unknown_nested_markup_is_not_success(tmp_path,markup):
    from ci_require_tests import check
    p=tmp_path/'results.xml';p.write_text(markup,encoding='utf-8')
    with pytest.raises(ValueError,match='структура'):check(p,['a'])


@pytest.mark.parametrize('kw',[{'no_skips':1},{'details':'false'},{'allowed_skips':'test'},{'allowed_skips':[None]},{'allowed_skips':['a','a']}])
def test_junit_policy_flags_and_allowlist_rejected_before_io(tmp_path,kw):
    from ci_require_tests import check
    with pytest.raises(ValueError):check(tmp_path/'missing',[],**kw)


@pytest.mark.parametrize('required',['a',[None],['a','a']])
def test_junit_invalid_required_names_before_io(tmp_path,required):
    from ci_require_tests import check
    with pytest.raises(ValueError):check(tmp_path/'missing',required)
