"""Isolated test launcher. No administrator privileges, no production data mounts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid
from snapshot_policy import safe_local, source_plan, read_manifest
from runner_env import sanitized_environment
from runner_lock import exclusive_run

ROOT=Path(__file__).resolve().parent
IMAGE='dns-checker-test:32.0.65'


def run(args, *, cwd=None, env=None):
    print('+', subprocess.list2cmdline([str(x) for x in args]), flush=True)
    return subprocess.run([str(x) for x in args],cwd=cwd,env=env).returncode


def checked(args, **kwargs):
    code=run(args,**kwargs)
    if code: raise RuntimeError(f'Command failed ({code}): {args[0]}')


def snapshot(root, target):
    """Validate all shipped source paths + lock before copying any files."""
    files=read_manifest(root)
    for name,src in source_plan(root,files):
        dst=target/name;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(src,dst)


def test_env(root):
    env=sanitized_environment(os.environ)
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
        base=safe_local(ROOT,'.test-results');base.mkdir(exist_ok=True)
        with exclusive_run(safe_local(ROOT,'.test-results/runner.lock')):
            if a.mode=='clean':clean(ROOT);return 0
            if not (ROOT/'uv.lock').is_file():raise ValueError('Run uv lock first; test requires a committed/current lock')
            results=base/uuid.uuid4().hex;results.mkdir();print('Reports:',results,flush=True)
            return docker(ROOT,results) if a.mode=='docker' else local(a.mode,ROOT,results,a.python)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('Test setup failed:',exc,file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())
