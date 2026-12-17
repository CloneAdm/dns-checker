import pytest
from route_history import compare,hops,ip,MAX_HOP_VALUES


@pytest.mark.parametrize('value',[None,[], '((192.0.2.1))','[192.0.2.1)', 'fe80::1%bad zone','fe80::1%'+('x'*128)])
def test_route_address_rejects_malformed_token(value):
    assert ip(value) is None


def test_route_address_accepts_single_matched_wrapper():
    assert ip('(192.0.2.1)')=='192.0.2.1'
    assert ip('[2001:0db8::1]')=='2001:db8::1'


def test_route_hops_sorted_by_ttl():
    result=hops({'Tool':'traceroute','Output':'3 192.0.2.3 1 ms\n1 192.0.2.1 1 ms'})
    assert [row['Hop'] for row in result]==[1,3]


def test_route_hop_value_budget_rejects_whole_result():
    raw='1 '+' '.join('1 ms' for _ in range(MAX_HOP_VALUES+1))
    assert hops({'Tool':'traceroute','Output':raw})==[]


def test_route_compare_rejects_unknown_tools_and_invalid_envelopes():
    route={'IP':'192.0.2.1','Tool':'unknown','Output':''}
    assert compare(route,route)['Status']=='INCOMPARABLE'
    assert compare(None,route)['Status']=='INCOMPARABLE'
    assert hops(None)==[]
