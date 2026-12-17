import pytest
from route_inventory import parse_address,record
from network_snapshot import validate_network,canonical_route


@pytest.mark.parametrize('value',['fe80::1%bad\n','fe80::1%bad\x00','fe80::1%'+'x'*257,'fe80::1%   '])
def test_network_addresses_reject_unsafe_zone(value):
    with pytest.raises(ValueError):parse_address(value)
    with pytest.raises(ValueError):record(6,value,'eth0',1)
    with pytest.raises(ValueError):canonical_route({'Family':6,'Gateway':value,'Interface':'eth0','Metric':1})
    with pytest.raises(ValueError):validate_network({'Interfaces':[],'DefaultRoutes':[],'SystemDNS':[value]})


def test_network_address_preserves_printable_interface_zone():
    assert str(parse_address('fe80::1%Local Area Connection'))=='fe80::1%Local Area Connection'
    assert record(6,'fe80::1%Local Area Connection','Local Area Connection',1)['Gateway']=='fe80::1'


def test_network_address_keeps_ipv4_ipv6_validation():
    assert str(parse_address('192.0.2.1'))=='192.0.2.1'
    assert str(parse_address('2001:0db8::1'))=='2001:db8::1'
    with pytest.raises(ValueError):parse_address('192.0.2.1%eth0')
