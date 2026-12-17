import threading
import json
import pytest
import network_snapshot as n
from cancellation import scope,Cancelled


def net():
    return {'Status':'OK','Interfaces':[],'DefaultRoutes':[],'SystemDNS':['192.0.2.1','192.0.2.2']}


def test_snapshot_validation_cancel_between_addresses(monkeypatch):
    stop=threading.Event()
    original=n.ipaddress.ip_address
    calls=[]
    def address(value):
        calls.append(value)
        result=original(value)
        stop.set()
        return result
    monkeypatch.setattr(n.ipaddress,'ip_address',address)
    with scope(stop),pytest.raises(Cancelled):
        n.validate_network(net())
    assert calls==['192.0.2.1']


def test_snapshot_load_respects_cancel(tmp_path):
    path=tmp_path/'snapshot.json'
    path.write_text(json.dumps({'Schema':1,'Network':net()}),encoding='utf-8')
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):n.load(path)


def test_legacy_timestamp_missing_is_partial_even_with_ok_status():
    old={'Schema':1,'Network':net()}
    new={**old,'CapturedUTC':'2026-12-17T12:00:00Z'}
    assert n.compare(old,new)['Partial']
    assert not n.compare(new,new)['Partial']


def test_in_memory_network_comparison_stays_compatible():
    data={'Network':net()}
    assert not n.compare(data,data)['Partial']
