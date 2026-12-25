"""Provision an OpenSSL 3 CLI on hosted Windows without a stale installer URL."""
import os
from pathlib import Path
import subprocess
import re
import tempfile
import time


CHANNEL = 'https://conda.anaconda.org/conda-forge'
PACKAGE = 'openssl=3.5.*'
CREATE_TIMEOUT = 600
RETRY_DELAY = 3
DIAGNOSTIC_LIMIT = 64 * 1024
RETRYABLE_HTTP = {408, 429, 500, 502, 503, 504}
HTTP_ERROR = re.compile(rb'^CondaHTTPError:\s+HTTP\s+([0-9]{3})\b')
OTHER_ERROR = re.compile(rb'^(?:Conda\w*Error|[A-Za-z]+Error):')
TRANSACTION = re.compile(rb'^(?:Preparing|Verifying|Executing|Rolling back) transaction', re.I)


def create_failure(trace):
    """Classify only complete bounded diagnostic bytes; do not publish URLs or raw logs."""
    trace.seek(0, os.SEEK_END)
    if trace.tell() > DIAGNOSTIC_LIMIT:
        return 'diagnostic_bound', ()
    trace.seek(0)
    codes = set()
    transaction = other = False
    diagnostic = trace.read(DIAGNOSTIC_LIMIT + 1)
    if len(diagnostic) > DIAGNOSTIC_LIMIT:
        return 'diagnostic_bound', ()
    for line in diagnostic.splitlines():
        line = line.strip()
        found = HTTP_ERROR.match(line)
        if found:
            codes.add(int(found[1]))
        elif OTHER_ERROR.match(line):
            other = True
        if TRANSACTION.match(line):
            transaction = True
    if transaction:
        return 'transaction_started', tuple(sorted(codes))
    if other or not codes:
        return 'unclassified_failure', tuple(sorted(codes))
    if not codes <= RETRYABLE_HTTP:
        return 'non_retryable_http', tuple(sorted(codes))
    return 'retryable_http', tuple(sorted(codes))



def version3(exe, env, run):
    if not exe.is_file():
        return False
    try:
        result = run([str(exe), 'version'], env=env, capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and result.stdout.startswith(b'OpenSSL 3.')


def setup(env, run=subprocess.run, *, clock=time.monotonic, sleep=time.sleep):
    root = Path(env['ProgramFiles'])
    candidates = [root/'OpenSSL-Win64'/'bin', root/'Git'/'usr'/'bin', root/'Git'/'mingw64'/'bin']
    for directory in candidates:
        if version3(directory/'openssl.exe', env, run):
            return directory
    conda_root = Path(env['CONDA'])
    conda = conda_root/'Scripts'/'conda.exe'
    if not conda.is_file():
        raise RuntimeError('Hosted Miniconda executable not found')
    runner_temp = Path(env['RUNNER_TEMP'])
    # Only the installation process needs the base Conda DLL search paths.
    installer_env = dict(env)
    installer_env['PATH'] = os.pathsep.join(map(str, (conda_root, conda_root/'Library'/'bin', conda_root/'Scripts', env.get('PATH', ''))))
    deadline = clock() + CREATE_TIMEOUT
    for attempt in (1, 2):
        # A failed create can leave a partial environment. Never retry against
        # it or remove an environment outside this isolated runner job.
        prefix = Path(tempfile.mkdtemp(prefix='dns-checker-openssl3-', dir=runner_temp))/'env'
        command = [str(conda), 'create', '--yes', '--prefix', str(prefix), '--no-default-packages', '--override-channels', '--strict-channel-priority', '--channel', CHANNEL, PACKAGE]
        remaining = deadline - clock()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, CREATE_TIMEOUT)
        with tempfile.TemporaryFile(dir=runner_temp) as trace:
            try:
                run(command, env=installer_env, check=True, timeout=remaining, stdout=trace, stderr=subprocess.STDOUT)
            except subprocess.CalledProcessError as exc:
                reason, codes = create_failure(trace)
                status = ','.join(map(str, codes)) or 'unknown'
                print(f'Conda create failed: attempt={attempt}/2 exit={exc.returncode} category={reason} http={status}', flush=True)
                if attempt == 2 or reason != 'retryable_http' or deadline - clock() <= RETRY_DELAY:
                    raise
                print('Retrying Conda create once with a fresh prefix (same channel and package).', flush=True)
                sleep(RETRY_DELAY)
                continue
            except subprocess.TimeoutExpired:
                print(f'Conda create failed: attempt={attempt}/2 category=timeout', flush=True)
                raise
            except OSError:
                print(f'Conda create failed: attempt={attempt}/2 category=launch_error', flush=True)
                raise
        directory = prefix/'Library'/'bin'
        if not version3(directory/'openssl.exe', env, run):
            raise RuntimeError('Conda environment did not provide OpenSSL 3')
        return directory



def main():
    if os.name != 'nt':
        raise SystemExit('This provisioning script is for hosted Windows only')
    directory = setup(os.environ)
    print('Verified OpenSSL 3:', directory, flush=True)
    with open(os.environ['GITHUB_PATH'], 'a', encoding='utf-8') as output:
        output.write(str(directory)+'\n')


if __name__ == '__main__':
    main()
