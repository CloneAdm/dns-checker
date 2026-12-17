"""Build local public source ZIPs; never publishes GitHub releases or tags."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import zipfile

from cancellation import checkpoint
from release_verify import read_bounded_file,verify
from test_runner import snapshot,MAX_SOURCE_FILE


ROOT=Path(__file__).resolve().parent
VERSION_PATTERN=r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})'


def version_tuple(value):
    if not isinstance(value,str) or not re.fullmatch(VERSION_PATTERN,value):
        raise ValueError('Некорректная версия')
    return tuple(map(int,value.split('.')))


def project_version(root):
    text=read_bounded_file(Path(root)/'pyproject.toml',262144).decode('utf-8')
    found=re.findall(r'(?m)^version[ \t]*=[ \t]*"([^"\r\n]+)"[ \t]*\r?$',text)
    if len(found)!=1:raise ValueError('Неоднозначная версия проекта')
    version_tuple(found[0])
    return found[0]


def publish_file(temp,target):
    """Atomic no-overwrite publication on a filesystem supporting hard links."""
    with temp.open('r+b') as handle:
        handle.flush()
        os.fsync(handle.fileno())
    checkpoint()
    os.link(temp,target)


def temporary_output(target):
    fd,name=tempfile.mkstemp(prefix='.release-',suffix='.tmp',dir=target.parent)
    os.close(fd)
    return Path(name)


def ensure_new(target):
    if not target.parent.is_dir():raise ValueError('Каталог назначения не существует')
    if target.exists() or target.is_symlink():raise FileExistsError(str(target))


def check_python_source(raw,name):
    """Compile trusted staged Python bytes without importing or executing them."""
    checkpoint()
    try:
        compile(raw,name,'exec',dont_inherit=True)
    except (SyntaxError,ValueError,OverflowError) as exc:
        raise ValueError(f'Некорректный синтаксис Python: {name}, line {getattr(exc,"lineno",None)}') from exc
    checkpoint()


def public(root,output_dir):
    """Use only the existing source manifest and uv.lock; verify before linking."""
    checkpoint()
    root=Path(root);output_dir=Path(output_dir)
    version=project_version(root)
    target=output_dir/f'dns-checker-public-v{version}.zip'
    ensure_new(target)
    with tempfile.TemporaryDirectory(prefix='dns-checker-release-') as work:
        staged=Path(work)/'source'
        snapshot(root,staged)
        checkpoint()
        if project_version(staged)!=version:raise ValueError('Версия изменилась при создании снимка')
        manifest=staged/'test-source-files.txt'
        if not manifest.is_file():raise ValueError('Манифест отсутствует в тестовом снимке')
        names=read_bounded_file(manifest,262144).decode('utf-8').splitlines()+['uv.lock']
        actual=sorted(p.relative_to(staged).as_posix() for p in staged.rglob('*') if p.is_file())
        if sorted(names)!=actual:raise ValueError('Снимок и манифест не совпадают')
        temp=temporary_output(target)
        try:
            with zipfile.ZipFile(temp,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9,allowZip64=False) as archive:
                for name in actual:
                    checkpoint()
                    entry=zipfile.ZipInfo('dns-checker/'+name,date_time=(1980,1,1,0,0,0))
                    entry.create_system=3
                    entry.external_attr=(stat.S_IFREG|(0o755 if name.endswith('.sh') else 0o644))<<16
                    entry.compress_type=zipfile.ZIP_DEFLATED
                    raw=read_bounded_file(staged/name,MAX_SOURCE_FILE)
                    if name.casefold().endswith('.py'):
                        check_python_source(raw,name)
                    archive.writestr(entry,raw,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
            result=verify(temp,source=True)
            if result['Version']!=version:raise ValueError('Архив и версия проекта не совпадают')
            publish_file(temp,target)
            return {**result,'Path':str(target),'Note':'Локальный кандидат; тестирование и релизные теги отдельно. Повторяемость байтов зависит от одинаковых исходников и zlib.'}
        finally:
            temp.unlink(missing_ok=True)


def collection(base,archives,target,*,source=False):
    """Build a sorted manifest for verified sibling archives; never overwrite."""
    from release_collection import check,MAX_COLLECTION_BYTES
    checkpoint()
    if type(source) is not bool:raise ValueError('source must be bool')
    base_version=version_tuple(base)
    target=Path(target);ensure_new(target)
    if isinstance(archives,(str,bytes,Path)):raise ValueError('Требуется список архивов')
    from itertools import islice
    try:
        paths=[]
        for p in islice(iter(archives),101):
            checkpoint();paths.append(Path(p))
    except TypeError as exc:raise ValueError('Требуется список архивов') from exc
    if not 1<=len(paths)<=100:raise ValueError('Требуется 1–100 архивов')
    planned=[]
    for path in paths:
        checkpoint()
        if path.parent.resolve()!=target.parent.resolve():
            raise ValueError('Архивы и манифест должны быть в одном каталоге')
        match=re.fullmatch(r'dns-checker-public-v('+VERSION_PATTERN+r')\.zip',path.name)
        if not match:raise ValueError('Некорректное имя архива')
        version=match.group(1);key=version_tuple(version)
        if key<=base_version:raise ValueError('Версия архива должна быть новее базы')
        planned.append((key,version,path))
    planned.sort(key=lambda entry:entry[0])
    if len({entry[0] for entry in planned})!=len(planned):raise ValueError('Повторяющаяся версия')
    # Refuse impossible budgets before decompressing any archive.
    from release_verify import file_signature
    expected_sizes={};total=0
    for _,version,path in planned:
        checkpoint()
        size=file_signature(path.lstat())[2]
        if not 1<=size<=50_000_000:raise ValueError('Некорректный размер архива')
        total+=size
        if total>MAX_COLLECTION_BYTES:raise ValueError('Превышен суммарный размер коллекции')
        expected_sizes[path]=size
    rows=[];total=0
    for _,version,path in planned:
        checkpoint()
        result=verify(path,source=True) if source else verify(path)
        if result['Version']!=version:raise ValueError('Имя архива и версия не совпадают')
        if result['Bytes']!=expected_sizes[path]:raise ValueError('Размер архива изменился после предварительной проверки')
        total+=result['Bytes']
        if total>MAX_COLLECTION_BYTES:raise ValueError('Превышен суммарный размер коллекции')
        row={'version':version,'archive':path.name,'sha256':result['SHA256'],'bytes':result['Bytes']}
        if source:row.update(source_tree_sha256=result['SourceTreeSHA256'],source_manifest_sha256=result['SourceManifestSHA256'])
        rows.append(row)
    manifest={'base':base,'latest':rows[-1]['version'],'releases':rows}
    if source:manifest['schema']=2
    temp=temporary_output(target)
    try:
        temp.write_text(json.dumps(manifest,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf-8',newline='\n')
        # Verify the actual serialized manifest, not only the in-memory object.
        result=check(temp)
        publish_file(temp,target)
        return {**result,'Path':str(target),'Base':base,'Latest':manifest['latest']}
    finally:
        temp.unlink(missing_ok=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output-dir',type=Path,help='Build one public source ZIP')
    p.add_argument('--collection',type=Path,help='Write a verified collection manifest')
    p.add_argument('--base',help='Base version for collection')
    p.add_argument('--source',action='store_true',help='Require strict source inventory for a collection')
    p.add_argument('archives',nargs='*',type=Path)
    a=p.parse_args()
    if a.output_dir is not None and a.collection is None and a.base is None and not a.archives and not a.source:
        action=lambda:public(ROOT,a.output_dir)
    elif a.collection is not None and a.output_dir is None and a.base is not None and a.archives:
        action=lambda:collection(a.base,a.archives,a.collection,source=a.source)
    else:p.error('Specify --output-dir OR --collection --base and archive paths')
    try:print(json.dumps(action(),ensure_ascii=False,indent=2))
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
