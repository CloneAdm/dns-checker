import argparse
import io
import os
from pathlib import Path
import subprocess
import sys
from cli_stdio import configure_windows_output


def test_windows_redirected_help_is_utf8():
    raw = io.BytesIO()
    with io.TextIOWrapper(raw, encoding='cp1252') as stream:
        configure_windows_output('win32', {}, (stream,))
        argparse.ArgumentParser(description='Диагностика DNS').print_help(stream)
        stream.flush()
        assert 'Диагностика DNS' in raw.getvalue().decode('utf-8')
        assert stream.encoding == 'utf-8'


def test_windows_console_and_explicit_encoding_preserved():
    class Terminal(io.TextIOWrapper):
        def isatty(self):
            return True
    with Terminal(io.BytesIO(), encoding='cp1251') as console, io.TextIOWrapper(io.BytesIO(), encoding='cp1251') as redirected:
        configure_windows_output('win32', {}, (console, None, io.StringIO()))
        configure_windows_output('win32', {'PYTHONIOENCODING':'cp1251'}, (redirected,))
        configure_windows_output('linux', {}, (redirected,))
        assert console.encoding == redirected.encoding == 'cp1251'


def test_windows_redirected_surrogate_is_safe():
    raw = io.BytesIO()
    with io.TextIOWrapper(raw, encoding='ascii') as stream:
        configure_windows_output('win32', {}, (stream,))
        stream.write('bad\ud800')
        stream.flush()
        assert raw.getvalue() == b'bad\\ud800'


def test_cli_help_redirected_process():
    env = dict(os.environ)
    if sys.platform == 'win32':
        env.pop('PYTHONIOENCODING', None)
        env.pop('PYTHONLEGACYWINDOWSSTDIO', None)
        env['PYTHONUTF8'] = '0'
    else:
        env['PYTHONIOENCODING'] = 'utf-8'
    script = Path(__file__).resolve().parents[1]/'check_dns.py'
    result = subprocess.run([sys.executable, str(script), '--help'], env=env, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr.decode('utf-8', errors='replace')
    assert 'Параметры' in result.stdout.decode('utf-8')
