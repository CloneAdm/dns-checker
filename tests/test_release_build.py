import zipfile
import pytest
import release_build as build


def source_fixture(tmp_path,version='40.9.0'):
    root=tmp_path/'source';root.mkdir()
    sources={'check_dns.py':f"VERSION = '{version}'\n",'pyproject.toml':f'version = "{version}"\n','README.md':'readme','config.json':'{}','run.sh':'#!/bin/sh\n'}
    for name,content in sources.items():(root/name).write_text(content,encoding='utf-8')
    (root/'test-source-files.txt').write_text('\n'.join(sorted([*sources,'test-source-files.txt']))+'\n',encoding='utf-8')
    (root/'uv.lock').write_text('lock',encoding='utf-8')
    (root/'config.local.json').write_text('PRIVATE',encoding='utf-8')
    out=tmp_path/'out';out.mkdir()
    return root,out


def test_public_zip_repeatable_and_verified(tmp_path):
    root,out=source_fixture(tmp_path)
    first=build.public(root,out);second_dir=tmp_path/'other';second_dir.mkdir()
    second=build.public(root,second_dir)
    assert first['Version']=='40.9.0' and first['SHA256']==second['SHA256']
    assert (out/'dns-checker-public-v40.9.0.zip').read_bytes()==(second_dir/'dns-checker-public-v40.9.0.zip').read_bytes()


def test_public_zip_private_excluded(tmp_path):
    root,out=source_fixture(tmp_path)
    result=build.public(root,out)
    with zipfile.ZipFile(result['Path']) as z:
        assert 'dns-checker/config.local.json' not in z.namelist()
        assert 'dns-checker/uv.lock' in z.namelist()
    assert (root/'config.local.json').read_text()=='PRIVATE'


def test_public_zip_existing_preserved(tmp_path):
    root,out=source_fixture(tmp_path);target=out/'dns-checker-public-v40.9.0.zip';target.write_bytes(b'keep')
    with pytest.raises(FileExistsError):build.public(root,out)
    assert target.read_bytes()==b'keep'


def test_public_zip_requires_manifest_in_snapshot(tmp_path):
    root,out=source_fixture(tmp_path)
    p=root/'test-source-files.txt';p.write_text(p.read_text().replace('test-source-files.txt\n',''))
    with pytest.raises(ValueError,match='Манифест'):build.public(root,out)
    assert not list(out.iterdir())


def test_public_zip_version_mismatch(tmp_path):
    root,out=source_fixture(tmp_path);(root/'check_dns.py').write_text("VERSION = '1.0.0'")
    with pytest.raises(ValueError,match='версий'):build.public(root,out)
    assert not list(out.iterdir())


def test_public_zip_cancel_before_io(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):build.public(tmp_path/'missing',tmp_path)


def test_public_zip_publish_failure_cleanup(tmp_path,monkeypatch):
    root,out=source_fixture(tmp_path)
    def fail(*args):raise OSError('publish failed')
    monkeypatch.setattr(build.os,'link',fail)
    with pytest.raises(OSError,match='publish failed'):build.public(root,out)
    assert not list(out.iterdir())


def test_public_zip_missing_target_directory(tmp_path):
    root,out=source_fixture(tmp_path)
    with pytest.raises(ValueError,match='Каталог'):build.public(root,out/'missing')


def test_public_zip_canonical_entry_metadata(tmp_path):
    root,out=source_fixture(tmp_path);result=build.public(root,out)
    with zipfile.ZipFile(result['Path']) as z:
        assert z.namelist()==sorted(z.namelist())
        assert all(x.date_time==(1980,1,1,0,0,0) for x in z.infolist())
        assert z.getinfo('dns-checker/run.sh').external_attr>>16&0o777==0o755
        assert z.getinfo('dns-checker/config.json').external_attr>>16&0o777==0o644


def test_public_zip_invalid_version(tmp_path):
    root,out=source_fixture(tmp_path,'040.9.0')
    with pytest.raises(ValueError,match='версия'):build.public(root,out)
    assert not list(out.iterdir())
