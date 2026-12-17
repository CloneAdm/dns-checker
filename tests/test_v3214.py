import subprocess
from pathlib import Path
from types import SimpleNamespace
import pytest
from ci_openssl import setup, version3, CHANNEL, PACKAGE


def env(tmp_path):
    return {'ProgramFiles':str(tmp_path/'programs'), 'CONDA':str(tmp_path/'conda'), 'RUNNER_TEMP':str(tmp_path/'temp'), 'PATH':'original'}


def executable(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    return path


def result(version=b'OpenSSL 3.5.10', code=0):
    return SimpleNamespace(returncode=code, stdout=version)


def test_openssl_uses_existing_3(tmp_path):
    e = env(tmp_path)
    exe = executable(Path(e['ProgramFiles'])/'Git'/'usr'/'bin'/'openssl.exe')
    def run(args, **kwargs):
        assert args == [str(exe), 'version']
        return result()
    assert setup(e, run) == exe.parent


def test_openssl_conda_fallback_isolated(tmp_path):
    e = env(tmp_path)
    original = e.copy()
    existing = executable(Path(e['ProgramFiles'])/'OpenSSL-Win64'/'bin'/'openssl.exe')
    conda = executable(Path(e['CONDA'])/'Scripts'/'conda.exe')
    dest = Path(e['RUNNER_TEMP'])/'dns-checker-openssl3'
    def run(args, **kwargs):
        if args[0] == str(existing):
            return result(b'OpenSSL 4.1.1')
        if args[0] == str(conda):
            assert '--override-channels' in args and '--no-default-packages' in args
            assert args[-2:] == [CHANNEL, PACKAGE]
            assert args[args.index('--prefix')+1] == str(dest)
            assert kwargs['check'] and kwargs['env']['PATH'] != e['PATH']
            executable(dest/'Library'/'bin'/'openssl.exe')
            return result()
        assert args == [str(dest/'Library'/'bin'/'openssl.exe'), 'version']
        assert kwargs['env'] == original
        return result()
    assert setup(e, run) == dest/'Library'/'bin'
    assert e == original


def test_openssl_fails_closed(tmp_path):
    e = env(tmp_path)
    with pytest.raises(RuntimeError, match='Miniconda'):
        setup(e, lambda *_a, **_kw:pytest.fail('unexpected command'))
    executable(Path(e['CONDA'])/'Scripts'/'conda.exe')
    dest = Path(e['RUNNER_TEMP'])/'dns-checker-openssl3'/'Library'/'bin'/'openssl.exe'
    def run(args, **kwargs):
        if 'create' in args:
            executable(dest)
        return result(b'OpenSSL 4.1.1')
    with pytest.raises(RuntimeError, match='did not provide'):
        setup(e, run)
    def broken(args, **kwargs):
        raise subprocess.CalledProcessError(1, args)
    with pytest.raises(subprocess.CalledProcessError):
        setup(e, broken)


def test_openssl_nonzero_or_timeout(tmp_path):
    exe = executable(tmp_path/'openssl.exe')
    assert not version3(exe, {}, lambda *_a, **_kw:result(code=1))
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 15)
    assert not version3(exe, {}, timeout)
