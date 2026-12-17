"""Use UTF-8 for redirected Windows CLI output without altering the console."""
import io
import os
import sys


def configure_windows_output(platform=None, environ=None, streams=None):
    platform = sys.platform if platform is None else platform
    environ = os.environ if environ is None else environ
    if platform != 'win32' or environ.get('PYTHONIOENCODING'):
        return
    if streams is None:
        streams = (sys.stdout, sys.stderr)
    for stream in streams:
        if isinstance(stream, io.TextIOWrapper) and not stream.isatty():
            stream.reconfigure(encoding='utf-8', errors='backslashreplace')
