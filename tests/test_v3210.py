import threading
import httpx
import pytest
from cancellation import Cancelled, scope
from ripe_http import lookup


def test_ripe_deduplicates_and_normalizes():
    seen = []
    def handler(request):
        seen.append(request.url.params['resource'])
        assert request.headers['accept-encoding'] == 'identity'
        value = {'asns':[15169, '15169', '13335'], 'prefix':'8.8.8.0/24'} if 'network-info' in request.url.path else {'holder':'Holder'}
        return httpx.Response(200, json={'status':'ok','data':value})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = lookup(client, '8.8.8.8', 1)
    assert result == {'Status':'OK','Prefix':'8.8.8.0/24','ASNs':[{'ASN':'15169','Holder':'Holder'},{'ASN':'13335','Holder':'Holder'}]}
    assert seen == ['8.8.8.8','15169','13335']


def test_ripe_rejects_unrelated_prefix_and_invalid_asn():
    for value in ({'asns':[1],'prefix':'1.1.1.0/24'}, {'asns':[True],'prefix':'8.8.8.0/24'}, {'asns':[4294967296],'prefix':'8.8.8.0/24'}, {'asns':[1]}, {'asns':'15169','prefix':'8.8.8.0/24'}):
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200,json={'data':value}))) as client:
            with pytest.raises(ValueError):
                lookup(client, '8.8.8.8', 1)


def test_ripe_strict_bounded_response():
    for response in (lambda: httpx.Response(200,content=b'{"data":{},"data":{}}'), lambda: httpx.Response(200,content=b'x'*65537), lambda: httpx.Response(200,json={'status':'error','data':{'asns':[]}})):
        with httpx.Client(transport=httpx.MockTransport(lambda _: response())) as client:
            with pytest.raises(ValueError):
                lookup(client, '8.8.8.8', 1)


def test_ripe_empty_and_holder_failure():
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200,json={'data':{'asns':[],'prefix':None}}))) as client:
        assert lookup(client, '8.8.8.8', 1) == {'Status':'NO_RECORDS','Prefix':None,'ASNs':[]}
    def handler(request):
        if 'network-info' in request.url.path:
            return httpx.Response(200,json={'data':{'asns':[15169],'prefix':'8.8.8.0/24'}})
        return httpx.Response(503)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert lookup(client, '8.8.8.8', 1)['ASNs'] == [{'ASN':'15169','Holder':None}]


def test_ripe_cancel_before_request():
    stop = threading.Event()
    stop.set()
    with httpx.Client(transport=httpx.MockTransport(lambda _: pytest.fail('request after cancel'))) as client, scope(stop):
        with pytest.raises(Cancelled):
            lookup(client, '8.8.8.8', 1)
