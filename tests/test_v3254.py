import json
import pytest
import network_snapshot as n
import local_network


def network(status='OK'):
    return {'Status':status,'Interfaces':[],'DefaultRoutes':[],'SystemDNS':[]}


@pytest.mark.parametrize('status',[None,'ERROR',True,{}])
def test_invalid_inventory_status_never_publishes_snapshot(tmp_path,monkeypatch,status):
    monkeypatch.setattr(local_network,'inventory',lambda:network(status))
    with pytest.raises(ValueError,match='статус'):
        n.capture(tmp_path/'snapshot.json')
    assert not list(tmp_path.iterdir())


def test_existing_snapshot_refused_before_inventory(tmp_path,monkeypatch):
    path=tmp_path/'snapshot.json'
    path.write_text('existing',encoding='utf-8')
    monkeypatch.setattr(local_network,'inventory',lambda:pytest.fail('Unexpected inventory'))
    with pytest.raises(FileExistsError):
        n.capture(path)
    assert path.read_text(encoding='utf-8')=='existing'


@pytest.mark.parametrize('stamp',[None,'2026-12-17','2026-12-17T12:00:00','2026-12-17T12:00:00+03:00','invalid'])
def test_saved_snapshot_rejects_invalid_utc(tmp_path,stamp):
    path=tmp_path/'snapshot.json'
    path.write_text(json.dumps({'Schema':1,'CapturedUTC':stamp,'Network':network()}),encoding='utf-8')
    with pytest.raises(ValueError,match='время'):
        n.load(path)


def test_saved_snapshot_preserves_partial_and_utc_z(tmp_path):
    path=tmp_path/'snapshot.json'
    data={'Schema':1,'CapturedUTC':'2026-12-17T12:00:00Z','Network':network('PARTIAL')}
    path.write_text(json.dumps(data),encoding='utf-8')
    assert n.load(path)==data
