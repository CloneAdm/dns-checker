import threading
import agent_health
from cancellation import checkpoint, current, scope


def test_heartbeat_loop_explicit_cancellation(monkeypatch):
    stop = threading.Event()
    def send(cfg):
        assert current.get() is stop
        stop.set()
        checkpoint()
    monkeypatch.setattr(agent_health, 'send', send)
    emitted = []
    assert agent_health.run({}, cycles=0, stop=stop, emit=emitted.append) == {'Completed':0,'Errors':0,'Last':None}
    assert not emitted and current.get() is None


def test_heartbeat_loop_inherited_cancellation(monkeypatch):
    stop = threading.Event()
    def send(cfg):
        stop.set()
        checkpoint()
    monkeypatch.setattr(agent_health, 'send', send)
    with scope(stop):
        assert agent_health.run({}, cycles=3)['Completed'] == 0
        assert current.get() is stop
    assert current.get() is None


def test_heartbeat_loop_preserves_completed_before_cancel(monkeypatch):
    class Stop(threading.Event):
        def wait(self, timeout=None):
            return self.is_set()
    stop = Stop()
    calls = []
    def send(cfg):
        calls.append(1)
        if len(calls) == 1:
            return {'Status':'ERROR'}
        stop.set()
        checkpoint()
    monkeypatch.setattr(agent_health, 'send', send)
    emitted = []
    result = agent_health.run({}, cycles=0, stop=stop, emit=emitted.append)
    assert result == {'Completed':1,'Errors':1,'Last':{'Status':'ERROR'}}
    assert emitted == [{'Status':'ERROR'}] and len(calls) == 2


def test_heartbeat_loop_pre_cancelled(monkeypatch):
    stop = threading.Event()
    stop.set()
    def send(cfg):
        raise AssertionError('unexpected request')
    monkeypatch.setattr(agent_health, 'send', send)
    assert agent_health.run({}, stop=stop)['Completed'] == 0
