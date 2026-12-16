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
                    archive.writestr(entry,read_bounded_file(staged/name,MAX_SOURCE_FILE),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
            result=verify(temp)
            if result['Version']!=version:raise ValueError('Архив и версия проекта не совпадают')
            publish_file(temp,target)
            return {**result,'Path':str(target),'Note':'Локальный кандидат; тестирование и релизные теги отдельно. Повторяемость байтов зависит от одинаковых исходников и zlib.'}
        finally:
            temp.unlink(missing_ok=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output-dir',required=True,type=Path)
    a=p.parse_args()
    try:print(json.dumps(public(ROOT,a.output_dir),ensure_ascii=False,indent=2))
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
