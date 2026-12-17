import pytest
from network_snapshot import validate_network, compare


def network(**updates):
    row = {'Family':6,'Gateway':'2001:db8::1','Interface':'VPN','Metric':10,'Table':'main'}
    row.update(updates)
    return {'Interfaces':[],'DefaultRoutes':[row],'SystemDNS':[],'Status':'OK'}


@pytest.mark.parametrize('updates', [{'Interface':' '},{'Interface':'x'*257},{'Table':True},{'Table':{}},{'Table':-1},{'Table':'\n'},{'Table':'x'*129}])
def test_snapshot_invalid_route_metadata(updates):
    with pytest.raises(ValueError):
        validate_network(network(**updates))


def diff(a,b):
    return compare({'Network':a},{'Network':b})


def test_snapshot_ignores_unknown_route_metadata():
    result = diff(network(Comment='old'),network(Comment='new',Gateway='2001:0db8::1'))
    assert not result['RoutesAdded'] and not result['RoutesRemoved']


def test_snapshot_preserves_meaningful_route_changes():
    for updates in ({'Metric':20},{'Table':'other'},{'Interface':'Other VPN'},{'Gateway':'2001:db8::2'}):
        result = diff(network(),network(**updates))
        assert len(result['RoutesAdded']) == len(result['RoutesRemoved']) == 1


def test_snapshot_direct_gateway_equivalence():
    result = diff(network(Gateway='::'),network(Gateway=None))
    assert not result['RoutesAdded'] and not result['RoutesRemoved']
