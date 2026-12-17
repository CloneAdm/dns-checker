import json
import pytest
from route_inventory import linux, windows, macos


@pytest.mark.parametrize('parser,row', [
    (lambda raw:linux(raw,4), {'dst':'default','gateway':'192.0.2.1','dev':'eth0'}),
    (windows, {'DestinationPrefix':'0.0.0.0/0','NextHop':'192.0.2.1','InterfaceAlias':'Ethernet'}),
])
def test_route_overflow_not_silently_truncated(parser, row):
    assert len(parser(json.dumps([row]*128))) == 128
    with pytest.raises(ValueError, match='oversized'):
        parser(json.dumps([row]*129))


@pytest.mark.parametrize('raw', [
    '{"dst":"default","gateway":"2001:db8::1","dev":"eth0"}',
    '{"dst":"default","gateway":12,"dev":"eth0"}',
    '{"dst":"default","dev":" "}',
    '{"dst":"default","dev":"eth0","metric":true}',
])
def test_linux_invalid_route_is_not_success(raw):
    with pytest.raises(ValueError):
        linux('['+raw+']',4)


def test_route_direct_and_scoped_gateway():
    assert linux('[{"dst":"default","dev":"eth0"}]',4)[0]['Gateway'] is None
    assert windows('{"DestinationPrefix":"::/0","NextHop":"::","InterfaceAlias":"VPN"}')[0]['Gateway'] is None
    assert windows('{"DestinationPrefix":"::/0","NextHop":"fe80::1%4","InterfaceAlias":"VPN"}')[0]['Gateway'] == 'fe80::1'
    assert macos('gateway: link#7\ninterface: en0',6)[0]['Gateway'] is None
    assert macos('gateway: 192.168.1.1\ninterface: en0',4)[0]['Interface'] == 'en0'


@pytest.mark.parametrize('raw', ['gateway: broken\ninterface: en0','gateway: ::1\ninterface: en0','gateway: 192.0.2.1','interface: en0\ninterface: en1'])
def test_macos_malformed_route_rejected(raw):
    with pytest.raises(ValueError):
        macos(raw,4)
