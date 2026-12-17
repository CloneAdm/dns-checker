"""Bound route subprocess output while it is being produced."""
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
    if not capture_output or not text:
        raise ValueError('Route process requires text capture')
    if type(timeout) not in (int, float) or not 0 < timeout <= 180 or not math.isfinite(timeout):
        raise ValueError('Invalid route process timeout')
    checkpoint()
    deadline = time.monotonic() + timeout
    grouped = os.name == 'posix'
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, **({'start_new_session': True} if grouped else {}))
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

    threads = [threading.Thread(target=drain, args=(stream, target), daemon=True)
               for stream, target in zip((process.stdout, process.stderr), buffers)]
    started = []
    try:
        for thread in threads:
            thread.start()
            started.append(thread)
        while True:
            checkpoint()
            if overflow.is_set():
                break
            if failed.is_set():
                raise OSError('Route output read failed')
            if process.poll() is not None and not any(t.is_alive() for t in started):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(args, timeout)
            overflow.wait(min(0.02, remaining))
    finally:
        try:
            if process.poll() is None or any(thread.is_alive() for thread in started):
                _stop_process(process, grouped)
        finally:
            try:
                process.wait(timeout=2)
            finally:
                for thread in started:
                    thread.join(timeout=0.5)
                for stream, thread in zip((process.stdout, process.stderr), threads):
                    if thread not in started:
                        stream.close()
    checkpoint()
    limited = overflow.is_set()
    if any(thread.is_alive() for thread in started):
        raise OSError('Route output readers did not terminate')
    if failed.is_set() and not limited:
        raise OSError('Route output read failed')
    encoding = encoding or locale.getpreferredencoding(False)
    output = [bytes(buf).decode(encoding, errors=errors).replace('\r\n', '\n').replace('\r', '\n') for buf in buffers]
    result = subprocess.CompletedProcess(args, process.returncode, *output)
    result.output_limited = limited
    return result
