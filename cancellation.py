"""Кооперативная отмена: незапущенные запросы не выполняются, незавершённый цикл не сохраняется."""
from contextvars import ContextVar
from contextlib import contextmanager


class Cancelled(Exception):
    pass


current = ContextVar('dns_checker_stop', default=None)


@contextmanager
def scope(stop):
    token = current.set(stop if stop is not None else current.get())
    try:
        yield
    finally:
        current.reset(token)


def checkpoint():
    stop = current.get()
    if stop is not None and stop.is_set():
        raise Cancelled('Проверка остановлена')
