"""Reserve the same ephemeral loopback port for TCP and UDP."""
from contextlib import contextmanager, ExitStack
import errno
import socket


@contextmanager
def paired_listeners(attempts=32):
    if type(attempts) is not int or not 1 <= attempts <= 128:
        raise ValueError('Invalid loopback bind attempt budget')
    last = None
    for _ in range(attempts):
        with ExitStack() as stack:
            tcp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            tcp.bind(('127.0.0.1', 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind(('127.0.0.1', port))
            except OSError as exc:
                # Windows has separate TCP/UDP excluded-port ranges.
                if exc.errno not in (errno.EADDRINUSE, errno.EACCES, 10013, 10048) and getattr(exc, 'winerror', None) not in (10013, 10048):
                    raise
                last = exc
                continue
            tcp.listen()
            yield tcp, udp, port
            return
    raise RuntimeError('Could not reserve paired loopback TCP/UDP port') from last
