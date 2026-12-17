import threading
import pytest
from cancellation import Cancelled, scope
from network_snapshot import canonical_route, compare


def snapshot(gateway='fe80::1', interface='VPN'):
    return {'Network':{'Interfaces':[],'DefaultRoutes':[{'Family':6,'Gateway':gateway,'Interface':interface,'Metric':10}],'SystemDNS':[],'Status':'OK'}}


@pytest.mark.parametrize('gateway',['fe80::1%4','fe80::1%eth0','fe80:0:0:0:0:0:0:1'])
def test_snapshot_route_gateway_zone_alias(gateway):
    result=compare(snapshot(gateway),snapshot())
    assert not result['RoutesAdded'] and not result['RoutesRemoved']


def test_snapshot_route_interface_remains_distinct():
    result=compare(snapshot('fe80::1%4','VPN'),snapshot('fe80::1%4','LAN'))
    assert len(result['RoutesAdded'])==len(result['RoutesRemoved'])==1


@pytest.mark.parametrize('bad',[None,[],{}, {'Network':None}])
def test_snapshot_compare_rejects_invalid_envelope(bad):
    with pytest.raises(ValueError):
        compare(bad,snapshot())


def test_snapshot_compare_cancel_before_validation():
    stop=threading.Event()
    stop.set()
    with scope(stop),pytest.raises(Cancelled):
        compare(None,None)


def test_snapshot_canonical_route_rejects_non_mapping():
    with pytest.raises(ValueError):
        canonical_route(None)
