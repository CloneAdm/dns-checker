import pytest
from route_inventory import macos
from local_network import inventory
from types import SimpleNamespace


@pytest.mark.parametrize('family,gateway',[(4,'192.0.2.1'),(6,'fe80::1%en0')])
def test_macos_valid_default_route_with_flags(family,gateway):
    route=macos(f'destination: default\nmask: default\ngateway: {gateway}\ninterface: en0\nflags: <UP,GATEWAY,DONE,STATIC>',family)[0]
    assert route['Gateway']==gateway.split('%')[0] and route['Family']==family


def test_macos_link_default_route():
    assert macos('destination: default\ngateway: link#3\ninterface: en0\nflags: <UP,STATIC>',4)[0]['Gateway'] is None


@pytest.mark.parametrize('extra',['destination: 192.0.2.2','mask: 255.255.255.255','flags: <UP,REJECT>','flags: <UP,BLACKHOLE>','flags: <UP,HOST>','flags: <GATEWAY>','flags: garbage','destination: default\ndestination: default'])
def test_macos_rejects_ambiguous_default_route(extra):
    with pytest.raises(ValueError):
        macos('interface: en0\n'+extra,4)


def test_macos_missing_gateway_flag_is_not_direct_route():
    with pytest.raises(ValueError,match='gateway'):
        macos('interface: en0\nflags: <UP,GATEWAY>',4)


def test_macos_inventory_keeps_other_family():
    def runner(args,**kwargs):
        return SimpleNamespace(stdout='interface: en0\nflags: <UP,REJECT>' if '-inet' in args else 'interface: en0\ngateway: fe80::1%en0\nflags: <UP,GATEWAY>')
    result=inventory('Darwin',runner,interface_reader=lambda:[],resolver_factory=lambda:SimpleNamespace(nameservers=[]))
    assert result['Status']=='PARTIAL' and len(result['DefaultRoutes'])==1 and result['DefaultRoutes'][0]['Family']==6
