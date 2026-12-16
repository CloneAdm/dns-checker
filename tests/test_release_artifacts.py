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
