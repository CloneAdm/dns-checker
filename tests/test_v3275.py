import io
import json
import threading
import pytest
import network_snapshot as n
import local_network
from cancellation import scope,Cancelled


def test_snapshot_writer_counts_encoded_bytes(monkeypatch):
    data={'Note':'Привет'}
    raw=json.dumps(data,ensure_ascii=False,indent=2,allow_nan=False).encode('utf-8')
    monkeypatch.setattr(n,'MAX_SNAPSHOT_BYTES',len(raw))
    handle=io.BytesIO()
    n.write_snapshot(handle,data)
    assert handle.getvalue()==raw
    monkeypatch.setattr(n,'MAX_SNAPSHOT_BYTES',len(raw)-1)
    handle=io.BytesIO()
    with pytest.raises(ValueError,match='слишком большой'):n.write_snapshot(handle,data)
    assert len(handle.getvalue())<=len(raw)-1


def test_snapshot_writer_stops_at_budget(tmp_path,monkeypatch):
    monkeypatch.setattr(n,'MAX_SNAPSHOT_BYTES',500)
    monkeypatch.setattr(local_network,'inventory',lambda:{'Status':'OK','Interfaces':[],'DefaultRoutes':[],'SystemDNS':[],'Note':'я'*1000})
    with pytest.raises(ValueError,match='слишком большой'):n.capture(tmp_path/'snapshot.json')
    assert not list(tmp_path.iterdir())


def test_snapshot_writer_respects_cancellation():
    stop=threading.Event()
    class Writer(io.BytesIO):
        def write(self,data):
            result=super().write(data)
            stop.set()
            return result
    handle=Writer()
    with scope(stop),pytest.raises(Cancelled):n.write_snapshot(handle,{'value':'data'})
    assert handle.getvalue()==b'{'


def test_snapshot_roundtrip_preserves_unicode(tmp_path,monkeypatch):
    data={'Status':'OK','Interfaces':[{'Name':'Локальная сеть','Up':True,'Addresses':['192.0.2.1']}],'DefaultRoutes':[],'SystemDNS':[]}
    monkeypatch.setattr(local_network,'inventory',lambda:data)
    path=tmp_path/'snapshot.json'
    assert n.capture(path)['Status']=='SAVED'
    assert n.load(path)['Network']==data
