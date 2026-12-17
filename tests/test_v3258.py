import json
import pytest
from network_snapshot import load,compare,validate_saved_snapshot


def legacy():
    return {'Schema':1,'Network':{'Interfaces':[],'DefaultRoutes':[],'SystemDNS':[]}}


def test_legacy_snapshot_readable_without_inventing_metadata(tmp_path):
    path=tmp_path/'legacy.json'
    data=legacy()
    path.write_text(json.dumps(data),encoding='utf-8')
    assert load(path)==data
    assert compare(data,data)['Partial'] is True


@pytest.mark.parametrize('field,value',[('Status',None),('Status','ERROR'),('CapturedUTC',None),('CapturedUTC','invalid')])
def test_legacy_snapshot_rejects_explicit_invalid_metadata(tmp_path,field,value):
    data=legacy()
    (data['Network'] if field=='Status' else data)[field]=value
    path=tmp_path/'legacy.json'
    path.write_text(json.dumps(data),encoding='utf-8')
    with pytest.raises(ValueError):load(path)


def test_capture_validation_still_requires_metadata():
    with pytest.raises(ValueError):
        validate_saved_snapshot(legacy(),require_metadata=True)


def test_legacy_snapshot_still_validates_addresses(tmp_path):
    data=legacy()
    data['Network']['SystemDNS']=['invalid']
    path=tmp_path/'legacy.json'
    path.write_text(json.dumps(data),encoding='utf-8')
    with pytest.raises(ValueError):load(path)
