"""Provision an OpenSSL 3 CLI on hosted Windows without a stale installer URL."""
import os
from pathlib import Path
import subprocess


CHANNEL = 'https://conda.anaconda.org/conda-forge'
PACKAGE = 'openssl=3.5.*'


def version3(exe, env, run):
    if not exe.is_file():
        return False
    try:
        result = run([str(exe), 'version'], env=env, capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and result.stdout.startswith(b'OpenSSL 3.')


def setup(env, run=subprocess.run):
    root = Path(env['ProgramFiles'])
    candidates = [root/'OpenSSL-Win64'/'bin', root/'Git'/'usr'/'bin', root/'Git'/'mingw64'/'bin']
    for directory in candidates:
        if version3(directory/'openssl.exe', env, run):
            return directory
    conda_root = Path(env['CONDA'])
    conda = conda_root/'Scripts'/'conda.exe'
    if not conda.is_file():
        raise RuntimeError('Hosted Miniconda executable not found')
    prefix = Path(env['RUNNER_TEMP'])/'dns-checker-openssl3'
    # Only the installation process needs the base Conda DLL search paths.
    installer_env = dict(env)
    installer_env['PATH'] = os.pathsep.join(map(str, (conda_root, conda_root/'Library'/'bin', conda_root/'Scripts', env.get('PATH', ''))))
    run([str(conda), 'create', '--yes', '--prefix', str(prefix), '--no-default-packages', '--override-channels', '--strict-channel-priority', '--channel', CHANNEL, PACKAGE], env=installer_env, check=True, timeout=600)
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
