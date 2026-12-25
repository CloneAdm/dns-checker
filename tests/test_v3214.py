import subprocess
from pathlib import Path
from types import SimpleNamespace
import pytest
from ci_openssl import setup, version3, CHANNEL, PACKAGE, CREATE_TIMEOUT, RETRY_DELAY, DIAGNOSTIC_LIMIT


def env(tmp_path):
    (tmp_path/'temp').mkdir(exist_ok=True)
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
    dest = None
    def run(args, **kwargs):
        nonlocal dest
        if args[0] == str(existing):
            return result(b'OpenSSL 4.1.1')
        if args[0] == str(conda):
            assert '--override-channels' in args and '--no-default-packages' in args
            assert args[-2:] == [CHANNEL, PACKAGE]
            dest = Path(args[args.index('--prefix')+1])
            assert dest.parent.parent == Path(e['RUNNER_TEMP']) and not dest.exists()
            assert dest.name == 'env' and dest.parent.name.startswith('dns-checker-openssl3-')
            assert kwargs['check'] and kwargs['env']['PATH'] != e['PATH']
            executable(dest/'Library'/'bin'/'openssl.exe')
            return result()
        assert args == [str(dest/'Library'/'bin'/'openssl.exe'), 'version']
        assert kwargs['env'] == original
        return result()
    chosen = setup(e, run)
    assert chosen == dest/'Library'/'bin'
    assert e == original


def test_openssl_fails_closed(tmp_path):
    e = env(tmp_path)
    with pytest.raises(RuntimeError, match='Miniconda'):
        setup(e, lambda *_a, **_kw:pytest.fail('unexpected command'))
    executable(Path(e['CONDA'])/'Scripts'/'conda.exe')
    def run(args, **kwargs):
        if 'create' in args:
            executable(Path(args[args.index('--prefix')+1])/'Library'/'bin'/'openssl.exe')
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


def prefix(args):
    return Path(args[args.index('--prefix')+1])


def conda_fixture(tmp_path):
    e = env(tmp_path)
    executable(Path(e['CONDA'])/'Scripts'/'conda.exe')
    return e


HTTP502 = b"CondaHTTPError: HTTP 502 Bad Gateway for url <https://example.invalid/credential-secret>\n"


def fail_create(args, kwargs, output):
    assert kwargs['stderr'] == subprocess.STDOUT and kwargs['check']
    kwargs['stdout'].write(output)
    raise subprocess.CalledProcessError(1, args)


def test_openssl_retry_observed_502_fresh_prefix_same_pins_budget(tmp_path, capsys):
    e = conda_fixture(tmp_path)
    original = e.copy()
    now = [100.0]
    calls = []
    sleeps = []
    def run(args, **kwargs):
        if 'create' not in args:
            assert args == [str(calls[-1][0]/'Library'/'bin'/'openssl.exe'), 'version']
            assert kwargs['env'] == original
            return result()
        dest = prefix(args)
        assert not dest.exists() and dest.parent.parent == Path(e['RUNNER_TEMP'])
        assert args[-2:] == [CHANNEL,PACKAGE]
        assert '--strict-channel-priority' in args and '--override-channels' in args
        calls.append((dest,kwargs['timeout']))
        if len(calls) == 1:
            # Model the failed transaction leaving an incomplete prefix.
            dest.mkdir()
            (dest/'partial').write_bytes(b'fixture')
            now[0] += 27
            fail_create(args,kwargs,HTTP502+HTTP502+b'Downloading and Extracting Packages: ...working... done\n')
        executable(dest/'Library'/'bin'/'openssl.exe')
        return result()
    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds
    chosen = setup(e,run,clock=lambda:now[0],sleep=sleep)
    assert len(calls) == 2 and calls[0][0] != calls[1][0]
    assert (calls[0][0]/'partial').read_bytes() == b'fixture'
    assert chosen == calls[1][0]/'Library'/'bin'
    assert [call[1] for call in calls] == [CREATE_TIMEOUT,CREATE_TIMEOUT-27-RETRY_DELAY]
    assert sleeps == [RETRY_DELAY] and e == original
    output = capsys.readouterr().out
    assert 'category=retryable_http http=502' in output
    assert 'credential-secret' not in output and 'https://' not in output


@pytest.mark.parametrize('output',[
    b'CondaHTTPError: HTTP 404 Not Found\n',
    HTTP502+b'CondaHTTPError: HTTP 401 Unauthorized\n',
    b'CondaError: repository metadata invalid\n',
    HTTP502+b'Preparing transaction: done\n',
    HTTP502+b'RuntimeError: unexpected failure\n',
    HTTP502+b'x'*(DIAGNOSTIC_LIMIT+1),
    b'generic failure mentioned HTTP 502\n',
])
def test_openssl_no_retry_for_unverified_or_permanent_failure(tmp_path, output):
    e = conda_fixture(tmp_path)
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        fail_create(args,kwargs,output)
    with pytest.raises(subprocess.CalledProcessError):
        setup(e,run,sleep=lambda *_:pytest.fail('unexpected retry'))
    assert len(calls) == 1


def test_openssl_retry_exhausts_once_and_never_verifies_partial(tmp_path, capsys):
    e = conda_fixture(tmp_path)
    calls = []
    sleeps = []
    def run(args, **kwargs):
        assert 'create' in args
        calls.append(prefix(args))
        fail_create(args,kwargs,HTTP502)
    with pytest.raises(subprocess.CalledProcessError):
        setup(e,run,sleep=sleeps.append)
    assert len(calls) == 2 and len(set(calls)) == 2
    assert sleeps == [RETRY_DELAY]
    assert 'attempt=2/2' in capsys.readouterr().out


def test_openssl_retry_not_admitted_without_remaining_budget(tmp_path):
    e = conda_fixture(tmp_path)
    now = [0]
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        now[0] = CREATE_TIMEOUT-1
        fail_create(args,kwargs,HTTP502)
    with pytest.raises(subprocess.CalledProcessError):
        setup(e,run,clock=lambda:now[0],sleep=lambda *_:pytest.fail('budget exhausted'))
    assert len(calls) == 1


def test_openssl_create_timeout_never_retries(tmp_path, capsys):
    e = conda_fixture(tmp_path)
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        kwargs['stdout'].write(HTTP502)
        raise subprocess.TimeoutExpired(args,kwargs['timeout'])
    with pytest.raises(subprocess.TimeoutExpired):
        setup(e,run,sleep=lambda *_:pytest.fail('timeout must not retry'))
    assert len(calls) == 1 and 'category=timeout' in capsys.readouterr().out


def test_openssl_successful_create_wrong_version_never_retries(tmp_path):
    e = conda_fixture(tmp_path)
    calls = []
    def run(args, **kwargs):
        if 'create' in args:
            calls.append(args)
            executable(prefix(args)/'Library'/'bin'/'openssl.exe')
            return result()
        return result(b'OpenSSL 4.0')
    with pytest.raises(RuntimeError, match='did not provide'):
        setup(e,run,sleep=lambda *_:pytest.fail('version failure must not retry'))
    assert len(calls) == 1
