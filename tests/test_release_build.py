import zipfile
import pytest
import release_build as build


def lock_text(version):
    return 'version = 1\n[[package]]\nname = "dns-checker"\nversion = "'+version+'"\nsource = { virtual = "." }\n'


def source_fixture(tmp_path,version='40.9.0'):
    root=tmp_path/'source';root.mkdir()
    sources={'check_dns.py':f"VERSION = '{version}'\n",'pyproject.toml':f'version = "{version}"\n','README.md':'readme','config.json':'{}','run.sh':'#!/bin/sh\n'}
    for name,content in sources.items():(root/name).write_text(content,encoding='utf-8')
    (root/'test-source-files.txt').write_text('\n'.join(sorted([*sources,'test-source-files.txt']))+'\n',encoding='utf-8')
    (root/'uv.lock').write_text(lock_text(version),encoding='utf-8')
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


def public_fixture(out,version):
    path=out/f'dns-checker-public-v{version}.zip'
    with zipfile.ZipFile(path,'w') as z:
        for name,text in [('check_dns.py',f"VERSION = '{version}'"),('pyproject.toml',f'version = "{version}"'),('README.md','ok'),('config.json','{}')]:
            z.writestr('dns-checker/'+name,text)
    return path


def test_collection_builder_orders_and_verifies(tmp_path):
    import json
    from release_collection import check
    a=public_fixture(tmp_path,'41.2.0');b=public_fixture(tmp_path,'41.10.0')
    target=tmp_path/'manifest.json'
    result=build.collection('41.0.0',[b,a],target)
    manifest=json.loads(target.read_text())
    assert [r['version'] for r in manifest['releases']]==['41.2.0','41.10.0']
    assert result['Latest']=='41.10.0' and check(target,result['ManifestSHA256'])['Verified']==2


def test_collection_builder_duplicate_before_verify(tmp_path,monkeypatch):
    a=tmp_path/'dns-checker-public-v41.1.0.zip'
    monkeypatch.setattr(build,'verify',lambda *args:pytest.fail('verified before preflight'))
    with pytest.raises(ValueError,match='Повторяющаяся'):build.collection('41.0.0',[a,a],tmp_path/'manifest.json')


def test_collection_builder_refuses_external_archive(tmp_path):
    out=tmp_path/'out';out.mkdir();a=public_fixture(tmp_path,'41.1.0')
    with pytest.raises(ValueError,match='одном каталоге'):build.collection('41.0.0',[a],out/'manifest.json')


def test_collection_builder_bad_archive_name(tmp_path):
    a=tmp_path/'wrong.zip'
    with pytest.raises(ValueError,match='имя архива'):build.collection('41.0.0',[a],tmp_path/'manifest.json')


def test_collection_builder_version_not_newer(tmp_path):
    a=tmp_path/'dns-checker-public-v41.0.0.zip'
    with pytest.raises(ValueError,match='новее'):build.collection('41.0.0',[a],tmp_path/'manifest.json')


def test_collection_builder_embedded_version_mismatch(tmp_path):
    a=public_fixture(tmp_path,'41.1.0');b=tmp_path/'dns-checker-public-v41.2.0.zip';a.rename(b)
    with pytest.raises(ValueError,match='Имя архива'):build.collection('41.0.0',[b],tmp_path/'manifest.json')


def test_collection_builder_existing_preserved(tmp_path):
    target=tmp_path/'manifest.json';target.write_text('keep')
    with pytest.raises(FileExistsError):build.collection('41.0.0',[],target)
    assert target.read_text()=='keep'


def test_collection_builder_revalidation_failure_cleanup(tmp_path,monkeypatch):
    import release_collection
    a=public_fixture(tmp_path,'41.1.0')
    def fail(*args):raise ValueError('revalidation failed')
    monkeypatch.setattr(release_collection,'check',fail)
    with pytest.raises(ValueError,match='revalidation failed'):build.collection('41.0.0',[a],tmp_path/'manifest.json')
    assert list(tmp_path.iterdir())==[a]


def test_collection_builder_budget(tmp_path,monkeypatch):
    import release_collection
    a=public_fixture(tmp_path,'41.1.0');monkeypatch.setattr(release_collection,'MAX_COLLECTION_BYTES',1)
    with pytest.raises(ValueError,match='суммарный'):build.collection('41.0.0',[a],tmp_path/'manifest.json')
    assert not (tmp_path/'manifest.json').exists()


def test_collection_builder_empty(tmp_path):
    with pytest.raises(ValueError,match='1–100'):build.collection('41.0.0',[],tmp_path/'manifest.json')


def source_zip(path,compression=zipfile.ZIP_STORED,mutation=None):
    files={'check_dns.py':"VERSION = '43.0.0'",'pyproject.toml':'version = "43.0.0"','README.md':'ok','config.json':'{}','uv.lock':lock_text('43.0.0')}
    declared=sorted((set(files)-{'uv.lock'})|{'test-source-files.txt'})
    if mutation=='duplicate':declared.append('README.md')
    elif mutation=='extra':files['extra.txt']='not declared'
    elif mutation=='missing':declared.append('missing.txt')
    elif mutation=='lock':files['uv.lock']=''
    elif mutation=='changed':files['README.md']='changed'
    files['test-source-files.txt']='\n'.join(declared)+'\n'
    if mutation=='manifest':files.pop('test-source-files.txt')
    with zipfile.ZipFile(path,'w',compression=compression) as z:
        for name,value in sorted(files.items()):z.writestr('dns-checker/'+name,value)


def test_source_inventory_independent_of_zip_compression(tmp_path):
    from release_verify import verify
    a=tmp_path/'a.zip';b=tmp_path/'b.zip'
    source_zip(a);source_zip(b,zipfile.ZIP_DEFLATED)
    left=verify(a,source=True);right=verify(b,source=True)
    assert left['SHA256']!=right['SHA256']
    assert left['SourceTreeSHA256']==right['SourceTreeSHA256']
    assert left['SourceManifestSHA256']==right['SourceManifestSHA256']


@pytest.mark.parametrize('mutation',['duplicate','extra','missing','lock','manifest'])
def test_source_inventory_rejects_incomplete_manifest(tmp_path,mutation):
    from release_verify import verify
    path=tmp_path/'source.zip';source_zip(path,mutation=mutation)
    assert verify(path)['Status']=='OK'
    with pytest.raises(ValueError):verify(path,source=True)


def test_source_inventory_digest_tracks_member_content(tmp_path):
    from release_verify import verify
    a=tmp_path/'a.zip';b=tmp_path/'b.zip'
    source_zip(a);source_zip(b,mutation='changed')
    left=verify(a,source=True);right=verify(b,source=True)
    assert left['SourceManifestSHA256']==right['SourceManifestSHA256']
    assert left['SourceTreeSHA256']!=right['SourceTreeSHA256']


def test_public_builder_returns_verified_source_inventory(tmp_path):
    root,out=source_fixture(tmp_path)
    result=build.public(root,out)
    assert result['SourceManifestVerified'] and result['SourceFiles']==7
    assert len(result['SourceTreeSHA256'])==64


def strict_collection(tmp_path):
    p=tmp_path/'dns-checker-public-v43.0.0.zip';source_zip(p)
    target=tmp_path/'manifest.json'
    result=build.collection('42.9.0',[p],target,source=True)
    return target,result


def test_source_collection_roundtrip(tmp_path):
    from release_collection import check
    target,result=strict_collection(tmp_path)
    assert result['Schema']==2 and result['SourceInventoryVerified']
    verified=check(target,result['ManifestSHA256'],require_source=True)
    assert verified['Verified']==1 and verified['SourceInventoryVerified']
    assert len(verified['Releases'][0]['SourceTreeSHA256'])==64


@pytest.mark.parametrize('field',['source_tree_sha256','source_manifest_sha256'])
def test_source_collection_tampered_inventory(tmp_path,field):
    import json
    from release_collection import check
    target,_=strict_collection(tmp_path)
    data=json.loads(target.read_text());data['releases'][0][field]='0'*64
    target.write_text(json.dumps(data))
    with pytest.raises(ValueError,match='Отпечатки'):check(target)


def test_source_collection_legacy_cannot_pass_source_gate(tmp_path,monkeypatch):
    import release_collection
    archive=public_fixture(tmp_path,'43.0.0');target=tmp_path/'manifest.json'
    result=build.collection('42.9.0',[archive],target)
    assert result['Schema']==1 and not result['SourceInventoryVerified']
    monkeypatch.setattr(release_collection,'verify',lambda *a,**k:pytest.fail('legacy source claim reached archive'))
    with pytest.raises(ValueError,match='схема'):release_collection.check(target,require_source=True)


def test_source_collection_refuses_legacy_archive(tmp_path):
    archive=public_fixture(tmp_path,'43.0.0');target=tmp_path/'manifest.json'
    with pytest.raises(ValueError):build.collection('42.9.0',[archive],target,source=True)
    assert not target.exists()


def test_source_collection_preflights_inventory_digest(tmp_path,monkeypatch):
    import json,release_collection
    target,_=strict_collection(tmp_path)
    data=json.loads(target.read_text());data['releases'][0]['source_tree_sha256']='bad'
    target.write_text(json.dumps(data))
    monkeypatch.setattr(release_collection,'verify',lambda *a,**k:pytest.fail('malformed digest reached archive'))
    with pytest.raises(ValueError,match='отпечатки'):release_collection.check(target)



def test_collection_builder_bounds_unlimited_iterable(tmp_path,monkeypatch):
    calls=[]
    def archives():
        for i in range(102):
            calls.append(i)
            yield tmp_path/f'dns-checker-public-v43.{i}.0.zip'
        pytest.fail('unbounded iterable consumed')
    monkeypatch.setattr(build,'verify',lambda *a,**k:pytest.fail('oversized list opened'))
    with pytest.raises(ValueError,match='1–100'):build.collection('42.9.0',archives(),tmp_path/'manifest.json')
    assert len(calls)==101


@pytest.mark.parametrize('archives',[None,'file.zip',b'file.zip'])
def test_collection_builder_invalid_iterable(tmp_path,archives):
    with pytest.raises(ValueError,match='список'):build.collection('42.9.0',archives,tmp_path/'manifest.json')


def test_collection_builder_preflights_total_before_verification(tmp_path,monkeypatch):
    import release_collection
    a=public_fixture(tmp_path,'43.0.0');b=public_fixture(tmp_path,'43.1.0')
    monkeypatch.setattr(release_collection,'MAX_COLLECTION_BYTES',a.stat().st_size+b.stat().st_size-1)
    monkeypatch.setattr(build,'verify',lambda *a,**k:pytest.fail('archive opened before total budget'))
    with pytest.raises(ValueError,match='суммарный'):build.collection('42.9.0',[a,b],tmp_path/'manifest.json')


def test_source_collection_rejects_physical_size_before_decompression(tmp_path,monkeypatch):
    import release_collection
    target,_=strict_collection(tmp_path)
    archive=tmp_path/'dns-checker-public-v43.0.0.zip'
    archive.write_bytes(archive.read_bytes()+b'extra')
    monkeypatch.setattr(release_collection,'verify',lambda *a,**k:pytest.fail('size mismatch decompressed'))
    with pytest.raises(ValueError,match='Размер'):release_collection.check(target)


def test_collection_builder_cancel_during_enumeration(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event()
    def archives():
        yield tmp_path/'a.zip'
        stop.set()
        yield tmp_path/'b.zip'
        pytest.fail('continued after cancellation')
    with scope(stop),pytest.raises(Cancelled):build.collection('42.9.0',archives(),tmp_path/'manifest.json')


@pytest.mark.parametrize('mutation',['wrong','duplicate','missing','remote','noncanonical'])
def test_public_builder_rejects_inconsistent_lock_metadata(tmp_path,mutation):
    root,out=source_fixture(tmp_path);lock=root/'uv.lock'
    text=lock.read_text()
    if mutation=='wrong':text=lock_text('40.8.0')
    elif mutation=='duplicate':text+=lock_text('40.9.0')
    elif mutation=='missing':text=text.replace('dns-checker','other')
    elif mutation=='remote':text=text.replace('virtual = "."','registry = "https://pypi.org/simple"')
    else:text=text.replace('40.9.0','040.9.0')
    lock.write_text(text,encoding='utf-8')
    with pytest.raises(ValueError,match='uv.lock'):build.public(root,out)
    assert not list(out.iterdir())


def test_public_builder_reports_lock_version(tmp_path):
    root,out=source_fixture(tmp_path)
    assert build.public(root,out)['LockProjectVersion']=='40.9.0'


def test_lock_metadata_size_budget(monkeypatch):
    import release_verify
    monkeypatch.setattr(release_verify,'MAX_LOCK_BYTES',4)
    with pytest.raises(ValueError,match='размер'):release_verify.lock_project_version(b'x'*5)



@pytest.mark.parametrize('field,extra',[('name','name = "other"'),('version','version = "40.8.0"'),('source','source = { virtual = "." }')])
def test_lock_metadata_rejects_duplicate_fields(field,extra):
    from release_verify import lock_project_version
    raw=lock_text('40.9.0')
    lines=raw.splitlines()
    index=next(i for i,line in enumerate(lines) if i>1 and line.startswith(field+' = '))
    lines.insert(index+1,extra)
    with pytest.raises(ValueError,match='uv.lock'):
        lock_project_version(('\n'.join(lines)+'\n').encode('utf-8'))


def test_lock_metadata_crlf():
    from release_verify import lock_project_version
    assert lock_project_version(lock_text('40.9.0').replace('\n','\r\n').encode('utf-8'))=='40.9.0'


def test_lock_metadata_ignores_nested_metadata():
    from release_verify import lock_project_version
    raw=lock_text('40.9.0')+'\n[package.metadata]\nname = "other"\n'
    assert lock_project_version(raw.encode('utf-8'))=='40.9.0'



def test_manifest_python_sources_compile():
    names=(build.ROOT/'test-source-files.txt').read_text(encoding='utf-8').splitlines()
    python_sources=[name for name in names if name.casefold().endswith('.py')]
    assert 'release_verify.py' in python_sources and 'check_dns.py' in python_sources
    for name in python_sources:
        build.check_python_source(build.read_bounded_file(build.ROOT/name,build.MAX_SOURCE_FILE),name)


@pytest.mark.parametrize('broken',[b'def invalid(:\n',b'return 1\n'])
def test_public_zip_rejects_broken_python(tmp_path,broken):
    root,out=source_fixture(tmp_path)
    (root/'broken.py').write_bytes(broken)
    manifest=root/'test-source-files.txt'
    manifest.write_text(manifest.read_text(encoding='utf-8')+'broken.py\n',encoding='utf-8')
    with pytest.raises(ValueError,match='broken.py'):
        build.public(root,out)
    assert not list(out.iterdir())


def test_public_zip_python_not_executed(tmp_path):
    root,out=source_fixture(tmp_path)
    p=root/'check_dns.py'
    p.write_text(p.read_text(encoding='utf-8')+'raise RuntimeError("must not execute")\n',encoding='utf-8')
    result=build.public(root,out)
    assert result['Status']=='OK'
    assert not list(root.rglob('*.pyc'))


def test_python_compile_respects_cancellation():
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        build.check_python_source(b'def broken(:','broken.py')



def test_release_file_signature_detects_posix_ctime_change():
    import stat
    from types import SimpleNamespace
    from release_verify import file_signature
    info=SimpleNamespace(st_mode=stat.S_IFREG|0o644,st_dev=1,st_ino=2,st_size=100,st_mtime_ns=123,st_ctime_ns=456)
    first=file_signature(info,windows=False)
    info.st_ctime_ns+=1
    assert file_signature(info,windows=False)!=first
    assert file_signature(info,windows=False)[:4]==first[:4]


def test_release_file_signature_windows_stable_across_ctime_disagreement():
    import stat
    from types import SimpleNamespace
    from release_verify import file_signature
    info=SimpleNamespace(st_mode=stat.S_IFREG|0o644,st_dev=1,st_ino=2,st_size=100,st_mtime_ns=123,st_ctime_ns=456)
    first=file_signature(info,windows=True)
    info.st_ctime_ns+=1
    assert file_signature(info,windows=True)==first
    info.st_mtime_ns+=1
    assert file_signature(info,windows=True)!=first


@pytest.mark.parametrize('limit',[True,-1,1.5])
def test_release_read_rejects_invalid_budget_before_io(tmp_path,limit):
    from release_verify import read_bounded_file
    with pytest.raises(ValueError,match='предел'):
        read_bounded_file(tmp_path/'absent',limit)


def test_release_read_zero_budget(tmp_path):
    from release_verify import read_bounded_file
    p=tmp_path/'empty';p.write_bytes(b'')
    assert read_bounded_file(p,0)==b''
    p.write_bytes(b'x')
    with pytest.raises(ValueError,match='размер'):
        read_bounded_file(p,0)
