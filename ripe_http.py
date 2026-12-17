"""Bounded RIPEstat queries and validation of BGP origin data."""
import ipaddress
import time
import httpx
from bounded_http import read_body
from cancellation import checkpoint
from strict_json import loads

BASE = 'https://stat.ripe.net/data/'


def data(client, endpoint, resource, deadline):
    checkpoint()
    if time.monotonic() >= deadline:
        raise ValueError('RIPEstat time budget exceeded')
    with client.stream('GET', BASE + endpoint + '/data.json', params={'resource': resource}, headers={'Accept-Encoding': 'identity'}) as response:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError('RIPEstat requires HTTP 200')
        result = loads(read_body(response, deadline, 65536).decode('utf-8'))
    if not isinstance(result, dict) or not isinstance(result.get('data'), dict):
        raise ValueError('Invalid RIPEstat response')
    if result.get('status', 'ok') != 'ok' or result.get('status_code', 200) != 200:
        raise ValueError('RIPEstat did not confirm success')
    return result['data']


def origin(value, address):
    entries = value.get('asns')
    if not isinstance(entries, list) or len(entries) > 1024:
        raise ValueError('Invalid origin ASN list')
    asns = []
    seen = set()
    for item in entries:
        if isinstance(item, str) and 1 <= len(item) <= 10 and item.isascii() and item.isdecimal():
            item = int(item)
        if type(item) is not int or not 1 <= item <= 4294967295:
            raise ValueError('Invalid origin ASN')
        if item not in seen:
            seen.add(item)
            asns.append(str(item))
    prefix = value.get('prefix')
    if prefix is None and not asns:
        return None, []
    if not isinstance(prefix, str) or '/' not in prefix or len(prefix) > 64:
        raise ValueError('Invalid BGP prefix')
    network = ipaddress.ip_network(prefix)
    if address not in network:
        raise ValueError('BGP prefix does not contain queried IP')
    return str(network), asns[:5]


def lookup(client, address, timeout):
    address = ipaddress.ip_address(address)
    deadline = time.monotonic() + min(90, max(1, timeout * 6))
    prefix, asns = origin(data(client, 'network-info', str(address), deadline), address)
    holders = []
    for asn in asns:
        checkpoint()
        holder = None
        try:
            value = data(client, 'as-overview', asn, deadline).get('holder')
            if isinstance(value, str) and value.isprintable() and 0 < len(value) <= 512:
                holder = value
        except (httpx.HTTPError, ValueError):
            pass
        holders.append({'ASN': asn, 'Holder': holder})
    return {'Status': 'OK' if holders else 'NO_RECORDS', 'Prefix': prefix, 'ASNs': holders}
