import sqlite3
import threading
from contextlib import contextmanager
import pytest
from cancellation import checkpoint, current, scope
from collector_queue import deliver


class Store:
    def __init__(self):
        self.conn = sqlite3.connect(':memory:')
        self.conn.row_factory = sqlite3.Row
        with self.conn as c:
            c.execute('CREATE TABLE runs(id TEXT PRIMARY KEY, agent TEXT, profile TEXT, received TEXT, payload TEXT)')
            c.execute('CREATE TABLE outbox(id TEXT PRIMARY KEY, collector TEXT, attempts INTEGER DEFAULT 0, next_try REAL DEFAULT 0, last_error TEXT DEFAULT "")')
            for ident in ('a','b','c'):
                c.execute('INSERT INTO runs VALUES (?, ?, ?, ?, ?)',(ident,'local','default',ident,'{}'))
                c.execute('INSERT INTO outbox(id,collector) VALUES (?,?)',(ident,'https://collector.test'))
    @contextmanager
    def connect(self):
        with self.conn:
            yield self.conn
    def pending(self):
        return {'Pending':self.conn.execute('SELECT count(*) FROM outbox').fetchone()[0]}
    def attempts(self):
        return dict(self.conn.execute('SELECT id,attempts FROM outbox'))


@pytest.fixture
def store():
    s = Store()
    try:
        yield s
    finally:
        s.conn.close()


def run(store, send, stop=None):
    return deliver(store, {'AgentName':'local'}, 'https://collector.test', False, stop, send, lambda _:None)


@pytest.mark.parametrize('explicit', [False,True])
def test_collector_queue_pre_cancelled(store, explicit):
    stop = threading.Event()
    stop.set()
    with scope(None if explicit else stop):
        result = run(store, lambda *_a, **_kw:pytest.fail('request after cancellation'), stop if explicit else None)
    assert result == {'Attempts':[],'Pending':3}
    assert store.attempts() == {'a':0,'b':0,'c':0}


@pytest.mark.parametrize('explicit', [False,True])
def test_collector_queue_cancel_during_send(store, explicit):
    stop = threading.Event()
    def send(*args, **kwargs):
        assert current.get() is stop
        stop.set()
        checkpoint()
    with scope(None if explicit else stop):
        result = run(store, send, stop if explicit else None)
    assert result == {'Attempts':[{'ID':'a','Status':'PENDING','Error':'Cancelled'}],'Pending':3}
    assert store.attempts() == {'a':1,'b':0,'c':0}
    assert current.get() is None


def test_collector_queue_preserves_confirmed_delivery(store):
    stop = threading.Event()
    def send(*args, **kwargs):
        stop.set()
    assert run(store, send, stop) == {'Attempts':[{'ID':'a','Status':'DELIVERED'}],'Pending':2}
    assert store.attempts() == {'b':0,'c':0}


def test_collector_queue_cancellation_preserves_new_lease(store):
    stop = threading.Event()
    def send(*args, **kwargs):
        with store.connect() as c:
            c.execute('UPDATE outbox SET attempts=2,next_try=9999999999,last_error="IN_FLIGHT" WHERE id="a"')
        stop.set()
        checkpoint()
    assert run(store, send, stop)['Attempts'] == [{'ID':'a','Status':'SUPERSEDED','Error':'Cancelled'}]
    assert store.attempts() == {'a':2,'b':0,'c':0}
    assert tuple(store.conn.execute('SELECT next_try,last_error FROM outbox WHERE id="a"').fetchone()) == (9999999999,'IN_FLIGHT')
