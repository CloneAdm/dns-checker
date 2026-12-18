import json
from types import SimpleNamespace
import pytest
from route_inventory import linux
from local_network import inventory


@pytest.mark.parametrize('kind',['blackhole','unreachable','prohibit','throw','local',None])
def test_linux_nonunicast_route_not_a_direct_gateway(kind):
    with pytest.raises(ValueError,match='route type'):
        linux(json.dumps([{'dst':'default','dev':'eth0','type':kind}]),4)


@pytest.mark.parametrize('extra',[{'nexthops':[{'dev':'eth1'}]},{'via':{'family':'inet6','addr':'2001:db8::1'}},{'encap':{'type':'mpls'}},{'nhid':10}])
def test_linux_unsupported_next_hop_not_a_direct_gateway(extra):
    with pytest.raises(ValueError,match='next-hop'):
        linux(json.dumps([{'dst':'default','dev':'eth0',**extra}]),4)


def test_linux_valid_unicast_direct_route():
    result=linux('[{"dst":"default","type":"unicast","dev":"eth0"}]',4)
    assert result[0]['Gateway'] is None


def test_linux_unsupported_family_preserves_other_inventory():
    def runner(args,**kwargs):
        raw='[{"dst":"default","type":"blackhole","dev":"eth0"}]' if '-4' in args else '[{"dst":"default","dev":"eth1","gateway":"2001:db8::1"}]'
        return SimpleNamespace(stdout=raw)
    result=inventory('Linux',runner,interface_reader=lambda:[],resolver_factory=lambda:SimpleNamespace(nameservers=['192.0.2.53']))
    assert result['Status']=='PARTIAL'
    assert len(result['DefaultRoutes'])==1 and result['DefaultRoutes'][0]['Family']==6
    assert result['SystemDNS']==['192.0.2.53']
