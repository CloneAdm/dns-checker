"""Fail-closed mutual exclusion for local test and cleanup commands."""
from contextlib import contextmanager
import os
import uuid


@contextmanager
def exclusive_run(path):
    token = f'{os.getpid()}:{uuid.uuid4().hex}\n'
    try:
        handle = path.open('x', encoding='ascii')
    except FileExistsError as exc:
        raise ValueError('Test runner lock exists; another run or interrupted run: '+str(path)) from exc
    try:
        with handle:
            handle.write(token)
        yield
    finally:
        # Never remove a replacement lock; preserve an unreadable lock for inspection.
        try:
            with path.open('r', encoding='ascii') as current:
                owned = current.read(128) == token
        except (OSError, UnicodeError):
            owned = False
        if owned:
            path.unlink()
