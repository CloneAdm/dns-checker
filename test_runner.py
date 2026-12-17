"""Isolated test launcher. No administrator privileges, no production data mounts."""
import argparse
import os
import re
import unicodedata
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

ROOT=Path(__file__).resolve().parent
IMAGE='dns-checker-test:45.18.0'
MAX_SOURCE_FILE=32*1024*1024
MAX_SOURCE_TOTAL=100*1024*1024


def run(args, *, cwd=None, env=None):
    print('+', subprocess.list2cmdline([str(x) for x in args]), flush=True)
    return subprocess.run([str(x) for x in args],cwd=cwd,env=env).returncode


def checked(args, **kwargs):
    code=run(args,**kwargs)
    if code: raise RuntimeError(f'Command failed ({code}): {args[0]}')


def redirected(path):
    try:
        info=path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info,'st_file_attributes',0)&0x400)


def source_signature(info, *, windows=None):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError('Source must be a regular single-link file')
    if getattr(info,'st_file_attributes',0)&0x400:raise ValueError('Source redirected')
    # Windows stat/lstat and fstat do not always expose identical ctime
    # semantics (notably Python 3.13). Keep stable identity, size and mtime
    # across APIs; on POSIX also use inode change time.
    windows=os.name=='nt' if windows is None else windows
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,None if windows else info.st_ctime_ns)


def copy_source(src,dst,expected):
    from cancellation import checkpoint
    checkpoint()
    if redirected(src):
        raise ValueError('Source redirected during snapshot')
    dst.parent.mkdir(parents=True,exist_ok=True)
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_NOFOLLOW',0)
    with os.fdopen(os.open(src,flags),'rb') as incoming:
        info=os.fstat(incoming.fileno())
        if source_signature(info)!=expected:
            raise ValueError('Source changed before snapshot')
        count=0
        with dst.open('xb') as outgoing:
            while True:
                checkpoint()
                chunk=incoming.read(65536)
                if not chunk:break
                count+=len(chunk)
                if count>expected[2]:
                    raise ValueError('Source grew during snapshot')
                outgoing.write(chunk)
        if count!=expected[2] or source_signature(os.fstat(incoming.fileno()))!=expected:
            raise ValueError('Source changed during snapshot')
        if redirected(src) or source_signature(src.stat())!=expected:
            raise ValueError('Source replaced during snapshot')
        checkpoint()
        os.chmod(dst,stat.S_IMODE(info.st_mode))


def safe_local(root, relative):
    path=root
    for part in PurePosixPath(relative).parts:
        path=path/part
        if redirected(path):
            raise ValueError(f'Symlink/junction refused: {path}')
    if not path.resolve().is_relative_to(root.resolve()):raise ValueError('Path escaped root')
    return path


def snapshot(root, target):
    """Only shipped source files + lock; never copy live settings or database."""
    from cancellation import checkpoint
    from release_verify import read_bounded_file
    checkpoint()
    root=Path(root);target=Path(target)
    manifest=safe_local(root,'test-source-files.txt')
    manifest_signature=source_signature(manifest.lstat())
    raw=read_bounded_file(manifest,262144,'Source manifest too large')
    if source_signature(manifest.lstat())!=manifest_signature:raise ValueError('Source manifest changed')
    files=raw.decode('utf-8').splitlines()
    if not 1<=len(files)<=2000 or len({unicodedata.normalize('NFC',name).casefold() for name in files+['uv.lock']})!=len(files)+1:raise ValueError('Invalid source manifest')
    copies=[];spellings={};total=0
    for name in files+['uv.lock']:
        checkpoint()
        p=PurePosixPath(name)
        if not p.parts or p.as_posix()!=name or p.is_absolute() or '..' in p.parts or '\\' in name or ':' in name or any(part.endswith((' ','.')) for part in p.parts):raise ValueError('Unsafe source path')
        if any(not part.isprintable() or any(c in '<>"|?*' for c in part) or unicodedata.normalize('NFC',part)!=part or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',part.split('.')[0].rstrip(' ')) for part in p.parts):raise ValueError('Unsafe source path')
        if any(part.casefold() in {'.git','.venv','.venv-test','.tools','.test-results','data','reports','config.local.json','.env','__pycache__','.pytest_cache','dist','build'} or part.casefold().startswith('.env.') for part in p.parts):raise ValueError('Private path in source manifest')
        if p.name.casefold().endswith(('.key','.pem','.sqlite','.sqlite3','.db','.pfx','.p12','.sqlite-wal','.sqlite-shm','.sqlite3-wal','.sqlite3-shm','.db-wal','.db-shm','.pyc','.schedule.lock')):raise ValueError('Private file in source manifest')
        for i in range(1,len(p.parts)+1):
            spelling='/'.join(p.parts[:i]);key=spelling.casefold()
            if key in spellings and spellings[key]!=spelling:raise ValueError('Source path collision')
            spellings[key]=spelling
        src=safe_local(root,name)
        if not src.is_file():raise ValueError(f'Missing source file: {name}')
        signature=source_signature(src.lstat())
        size=signature[2]
        total+=size
        if size>MAX_SOURCE_FILE or total>MAX_SOURCE_TOTAL:
            raise ValueError('Source snapshot exceeds size budget')
        copies.append((src,name,signature))
    target=Path(target)
    if redirected(target) or (target.exists() and (not target.is_dir() or any(target.iterdir()))):
        raise ValueError('Snapshot target must be absent or an empty directory')
    # Build completely outside the final destination; a failed copy never
    # exposes a partial snapshot to uv or Docker.
    with tempfile.TemporaryDirectory(prefix='.snapshot-',dir=target.parent) as tmp:
        staged=Path(tmp)/'source';staged.mkdir()
        for src,name,signature in copies:
            checkpoint()
            if source_signature(safe_local(root,name).lstat())!=signature:raise ValueError('Source changed before copy')
            copy_source(src,staged/name,signature)
        # Recheck every source after all copies, not just immediately after its
        # own copy. This detects edits to earlier members during staging.
        for src,name,signature in copies:
            checkpoint()
            if source_signature(safe_local(root,name).lstat())!=signature:raise ValueError('Source changed after copy')
        if source_signature(safe_local(root,'test-source-files.txt').lstat())!=manifest_signature:
            raise ValueError('Source manifest changed')
        checkpoint()
        if redirected(target):
            raise ValueError('Snapshot target redirected')
        if target.exists():
            target.rmdir()
        staged.rename(target)


def test_env(root):
    env={k:v for k,v in os.environ.items() if not k.upper().startswith('DNS_CHECKER_') and k.upper() not in {'VIRTUAL_ENV','PYTHONPATH','PYTHONHOME','UV_PROJECT_ENVIRONMENT'}}
    tool_dirs=[safe_local(root,x) for x in ('.tools/openssl/bin','.tools/bin')]
    env['PATH']=os.pathsep.join([str(x) for x in tool_dirs if x.is_dir()]+[env.get('PATH','')])
    env.update(UV_PROJECT_ENVIRONMENT=str(safe_local(root,'.venv-test')),PLAYWRIGHT_BROWSERS_PATH=str(safe_local(root,'.tools/test-browsers')),UV_LINK_MODE='copy',PYTHONDONTWRITEBYTECODE='1')
    return env


def local(mode, root, results, python=None):
    env=test_env(root); uv=shutil.which('uv') or safe_local(root,'.tools/uv/uv.exe' if os.name=='nt' else '.tools/uv/uv')
    if not Path(uv).is_file():raise ValueError('uv not found; install the project-local uv first')
    with tempfile.TemporaryDirectory(prefix='dns-checker-test-') as tmp:
        work=Path(tmp);snapshot(root,work)
        if mode=='full':
            openssl=shutil.which('openssl',path=env['PATH'])
            if not openssl or not subprocess.check_output([openssl,'version'],text=True).startswith('OpenSSL 3.'):
                raise ValueError('Full requires OpenSSL 3 in PATH or .tools/openssl/bin; use Docker for all Linux dependencies')
        args=[uv,'sync','--locked','--all-extras']
        if mode=='full':args+=['--group','browser']
        if python:args+=['--python',python]
        checked(args,cwd=work,env=env)
        exe=Path(env['UV_PROJECT_ENVIRONMENT'])/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
        if mode=='full':
            env['DNS_CHECKER_REQUIRE_BROWSER']='1'
            checked([exe,'-m','playwright','install','chromium'],cwd=work,env=env)
        else:print('Quick: skips may occur; not a release certification.',flush=True)
        code=run([exe,'-m','pytest','-q','-rs',f'--junitxml={results / "junit.xml"}'],cwd=work,env=env)
        if not code and mode=='full':code=run([exe,'ci_skip_policy.py',results/'junit.xml'],cwd=work,env=env)
        return code


def container_suite():
    report=Path('/tmp/dns-checker-test-results/junit.xml')
    # A disposable test container has no need for pytest's persistent cache.
    code=run([sys.executable,'-m','pytest','-q','-rs','-p','no:cacheprovider',f'--junitxml={report}'],cwd=ROOT)
    return code or run([sys.executable,'ci_skip_policy.py',report],cwd=ROOT)


def docker(root,results):
    name='dns-checker-test-'+uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix='dns-checker-docker-') as tmp:
        work=Path(tmp);snapshot(root,work)
        checked(['docker','build','-f',work/'Dockerfile.test','-t',IMAGE,work])
    checked(['docker','create','--name',name,'--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--cpus','4','--memory','4g','--pids-limit','512','--shm-size','512m',IMAGE])
    try:
        code=run(['docker','start','-a',name])
        inspected=subprocess.run(['docker','inspect','--format','{{.State.ExitCode}}',name],capture_output=True,text=True,check=True)
        code=code or int(inspected.stdout.strip())
        copied=run(['docker','cp',name+':/tmp/dns-checker-test-results/.',results])
        return code or copied
    finally:run(['docker','rm','-f',name])


def clean(root):
    for relative in ('.venv-test','.tools/test-browsers'):
        path=safe_local(root,relative)
        if path.exists():shutil.rmtree(path)
    print('Test environment removed; reports, .venv, local config and database preserved.')


def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=['quick','full','docker','clean','container-suite']);p.add_argument('--python');a=p.parse_args()
    try:
        if a.mode=='container-suite':return container_suite()
        if a.mode=='clean':clean(ROOT);return 0
        if not (ROOT/'uv.lock').is_file():raise ValueError('Run uv lock first; test requires a committed/current lock')
        base=safe_local(ROOT,'.test-results');base.mkdir(exist_ok=True)
        results=base/uuid.uuid4().hex;results.mkdir();print('Reports:',results,flush=True)
        return docker(ROOT,results) if a.mode=='docker' else local(a.mode,ROOT,results,a.python)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('Test setup failed:',exc,file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())
