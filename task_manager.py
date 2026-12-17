"""Единый жизненный цикл фоновых задач интерфейса, без принудительного убийства потоков."""
import threading
import time
from cancellation import Cancelled


class TaskManager:
    def __init__(self):
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.thread = None
        self.name = ''
        self.state = 'IDLE'
        self.started = self.finished = None
        self.error = None

    def start(self, name, target, args=()):
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise RuntimeError('Дождитесь завершения активной задачи')
            self.stop.clear()
            self.name, self.state, self.error = name, 'RUNNING', None
            self.started, self.finished = time.monotonic(), None

            def execute():
                try:
                    from cancellation import scope, checkpoint
                    with scope(self.stop):
                        checkpoint()
                        target(*args)
                except Cancelled:
                    with self.lock:
                        self.stop.set()
                except Exception as exc:
                    with self.lock:
                        self.error = type(exc).__name__
                finally:
                    with self.lock:
                        self.finished = time.monotonic()
                        self.state = 'ERROR' if self.error else 'CANCELLED' if self.stop.is_set() else 'FINISHED'
            self.thread = threading.Thread(target=execute, daemon=True, name='dns-checker-task')
            try:
                self.thread.start()
            except Exception as exc:
                self.error = type(exc).__name__
                self.finished = time.monotonic()
                self.state = 'ERROR'
                self.thread = None
                raise

    def active(self):
        with self.lock:
            return bool(self.thread and self.thread.is_alive())

    def fail(self, exc):
        with self.lock:
            if isinstance(exc,Cancelled):
                self.stop.set()
            else:self.error=type(exc).__name__

    def cancel(self):
        with self.lock:
            if self.state == 'RUNNING':
                self.stop.set()

    def snapshot(self):
        with self.lock:
            state = 'STOPPING' if self.state == 'RUNNING' and self.stop.is_set() else self.state
            elapsed = round(((self.finished if self.finished is not None else time.monotonic())-self.started), 2) if self.started is not None else 0
            return {'Name': self.name, 'State': state, 'ElapsedSeconds': elapsed, 'Error': self.error}
