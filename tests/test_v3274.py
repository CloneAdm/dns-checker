import pytest
import network_snapshot as n
import local_network


def network(counts,dns=()):
    return {'Status':'OK','Interfaces':[{'Name':f'eth{i}','Up':True,'Addresses':['192.0.2.1']*count} for i,count in enumerate(counts)],'DefaultRoutes':[],'SystemDNS':list(dns)}


def test_snapshot_aggregate_address_budget(monkeypatch):
    monkeypatch.setattr(n,'MAX_NETWORK_ADDRESSES',3)
    n.validate_network(network([2,1]))
    with pytest.raises(ValueError,match='общий бюджет'):
        n.validate_network(network([2,2]))


def test_snapshot_dns_counts_towards_address_budget(monkeypatch):
    monkeypatch.setattr(n,'MAX_NETWORK_ADDRESSES',2)
    n.validate_network(network([1],['192.0.2.53']))
    with pytest.raises(ValueError,match='общий бюджет'):
        n.validate_network(network([2],['192.0.2.53']))
    with pytest.raises(ValueError,match='общий бюджет'):
        n.validate_network(network([],['192.0.2.1']*3))


def test_snapshot_oversized_interface_rejected_before_address_scan(monkeypatch):
    data=network([1001])
    monkeypatch.setattr(n,'parse_address',lambda *a:pytest.fail('oversized interface parsed'))
    with pytest.raises(ValueError,match='IP интерфейса'):
        n.validate_network(data)


def test_snapshot_budget_prevents_publication(tmp_path,monkeypatch):
    monkeypatch.setattr(n,'MAX_NETWORK_ADDRESSES',2)
    monkeypatch.setattr(local_network,'inventory',lambda:network([2,1]))
    with pytest.raises(ValueError,match='общий бюджет'):
        n.capture(tmp_path/'snapshot.json')
    assert not list(tmp_path.iterdir())


def test_snapshot_comparison_enforces_same_address_budget(monkeypatch):
    monkeypatch.setattr(n,'MAX_NETWORK_ADDRESSES',2)
    with pytest.raises(ValueError,match='общий бюджет'):
        n.compare({'Network':network([1])},{'Network':network([2,1])})
