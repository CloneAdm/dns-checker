from types import SimpleNamespace
import threading
import pytest
from cancellation import scope, Cancelled
from local_network import inventory
from network_snapshot import validate_network


def no_call(*args, **kwargs):
    pytest.fail('Unexpected operation')


def routes(args, **kwargs):
    return SimpleNamespace(stdout='[{"dst":"default","dev":"eth0","gateway":"192.0.2.1"}]' if '-4' in args else '[]')


def resolver():
    return SimpleNamespace(nameservers=['192.0.2.53'])


def interfaces():
    return [{'Name':'eth0','Up':True,'Addresses':['192.0.2.2']}]


def test_inventory_cancel_before_system_commands():
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        inventory('Linux',no_call,interface_reader=no_call,resolver_factory=no_call)


def test_inventory_cancel_between_system_commands():
    stop=threading.Event();calls=[]
    def runner(args,**kwargs):
        calls.append(args);stop.set();return routes(args,**kwargs)
    with scope(stop),pytest.raises(Cancelled):
        inventory('Linux',runner,interface_reader=no_call,resolver_factory=no_call)
    assert len(calls)==1


def test_inventory_cancel_after_dns():
    stop=threading.Event()
    def read_dns():
        stop.set();return resolver()
    with scope(stop),pytest.raises(Cancelled):
        inventory('Linux',routes,interface_reader=no_call,resolver_factory=read_dns)


def test_inventory_partial_preserves_valid_components():
    def broken():raise OSError('private local details')
    result=inventory('Linux',routes,interface_reader=broken,resolver_factory=resolver)
    validate_network(result)
    assert result['Status']=='PARTIAL' and result['Interfaces']==[]
    assert len(result['DefaultRoutes'])==1 and result['SystemDNS']==['192.0.2.53']
    assert result['Errors']==['Interfaces: OSError']


def test_inventory_invalid_dns_becomes_partial():
    result=inventory('Linux',routes,interface_reader=interfaces,resolver_factory=lambda:SimpleNamespace(nameservers=['invalid']))
    validate_network(result)
    assert result['Status']=='PARTIAL' and result['SystemDNS']==[] and result['Interfaces']==interfaces()


def test_inventory_invalid_table_becomes_partial():
    def runner(args,**kwargs):
        return SimpleNamespace(stdout='[{"dst":"default","dev":"eth0","table":true}]' if '-6' in args else routes(args,**kwargs).stdout)
    result=inventory('Linux',runner,interface_reader=interfaces,resolver_factory=resolver)
    validate_network(result)
    assert result['Status']=='PARTIAL' and len(result['DefaultRoutes'])==1


def test_inventory_success():
    result=inventory('Linux',routes,interface_reader=interfaces,resolver_factory=resolver)
    validate_network(result)
    assert result['Status']=='OK' and result['Errors']==[]
