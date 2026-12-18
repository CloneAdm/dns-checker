"""Bound route subprocess output while it is being produced."""
import codecs
import io
import locale
import math
import os
import signal
import subprocess
import threading
import time
from cancellation import checkpoint
from route_history import ROUTE_OUTPUT_LIMIT


def _stop_process(process, grouped):
    try:
        if grouped:
            # The group was created specifically for this command.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    finally:
        if process.poll() is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass


def run(args, *, capture_output, text, errors, timeout, env, encoding=None):
    """Capture at most ROUTE_OUTPUT_LIMIT bytes per stream; kill on overflow or cancellation."""
    if capture_output is not True or text is not True:
        raise ValueError('Route process requires text capture')
    if type(timeout) not in (int, float) or not 0 < timeout <= 180 or not math.isfinite(timeout):
        raise ValueError('Invalid route process timeout')
    encoding = locale.getpreferredencoding(False) if encoding is None else encoding
    try:
        codecs.lookup(encoding)
        codecs.lookup_error(errors)
        with io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors=errors):
            pass
    except (LookupError, TypeError) as exc:
        raise ValueError('Invalid route process text codec') from exc
    checkpoint()
    deadline = time.monotonic() + timeout
    grouped = os.name == 'posix'
    overflow = threading.Event()
    failed = threading.Event()
    buffers = [bytearray(), bytearray()]

    def drain(stream, target):
        try:
            with stream:
                while True:
                    block = stream.read1(4096)
                    if not block:
                        return
                    room = ROUTE_OUTPUT_LIMIT - len(target)
                    target.extend(block[:room])
                    if len(block) > room:
                        overflow.set()
                        return
        except (OSError, ValueError):
            failed.set()

    threads = []
    started = []
    completed = False
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, **({'start_new_session': True} if grouped else {}))
    try:
        threads = [threading.Thread(target=drain, args=(stream, target), daemon=True)
                   for stream, target in zip((process.stdout, process.stderr), buffers)]
        for thread in threads:
            thread.start()
            started.append(thread)
        while True:
            checkpoint()
            if overflow.is_set():
                break
            if failed.is_set():
                raise OSError('Route output read failed')
            # Do not reap the process-group leader while inherited pipes remain open.
            if not any(t.is_alive() for t in started) and process.poll() is not None:
                completed = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(args, timeout)
            overflow.wait(min(0.02, remaining))
    finally:
        try:
            if not completed:
                _stop_process(process, grouped)
        finally:
            try:
                process.wait(timeout=2)
            finally:
                for thread in started:
                    thread.join(timeout=0.5)
                for i, stream in enumerate((process.stdout, process.stderr)):
                    if i >= len(threads) or threads[i] not in started:
                        stream.close()
    checkpoint()
    limited = overflow.is_set()
    if any(thread.is_alive() for thread in started):
        raise OSError('Route output readers did not terminate')
    if failed.is_set() and not limited:
        raise OSError('Route output read failed')
    output = [bytes(buf).decode(encoding, errors=errors).replace('\r\n', '\n').replace('\r', '\n') for buf in buffers]
    result = subprocess.CompletedProcess(args, process.returncode, *output)
    result.output_limited = limited
    return result
