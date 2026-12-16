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
        return {'platform':platform,'total':900,'passed':900,'allowed_skips':[]}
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
