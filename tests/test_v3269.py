import hashlib
import json
import zipfile
import pytest
import release_collection as collection
from release_verify import verify


@pytest.mark.parametrize('size',[0,True,50_000_001,-1,'1'])
def test_release_invalid_expected_size_before_open(tmp_path,size):
    with pytest.raises(ValueError,match='размер'):
        verify(tmp_path/'missing',expected_size=size)


def test_release_invalid_pin_before_open(tmp_path):
    with pytest.raises(ValueError,match='SHA256'):
        verify(tmp_path/'missing',expected='bad')


@pytest.mark.parametrize('delta',[-1,1])
def test_release_manifest_size_checked_before_zip_parse(tmp_path,delta):
    path=tmp_path/'not-a-zip';path.write_bytes(b'123456')
    with pytest.raises(ValueError,match='Размер ZIP'):
        verify(path,expected_size=6+delta)


def test_collection_passes_exact_expected_size(tmp_path,monkeypatch):
    path=tmp_path/'manifest.json'
    row={'version':'32.0.69','archive':'dns-checker-public-v32.0.69.zip','sha256':'a'*64,'bytes':123}
    path.write_text(json.dumps({'base':'32.0.68','latest':'32.0.69','releases':[row]}))
    def check(file,pin,size):
        assert file==tmp_path/row['archive'] and pin==row['sha256'] and size==123
        return {'Version':row['version'],'SHA256':pin,'Bytes':size}
    monkeypatch.setattr(collection,'verify',check)
    assert collection.check(path)['Verified']==1


def test_release_exact_size_accepts_real_zip(tmp_path):
    path=tmp_path/'release.zip'
    with zipfile.ZipFile(path,'w') as z:
        for name,content in [('check_dns.py',"VERSION = '32.0.69'"),('pyproject.toml','version = "32.0.69"'),('config.json','{}'),('README.md','x')]:
            z.writestr('dns-checker/'+name,content)
    raw=path.read_bytes()
    assert verify(path,hashlib.sha256(raw).hexdigest(),len(raw))['HashVerified']
