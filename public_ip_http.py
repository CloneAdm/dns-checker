"""Strict public IP service response, without accepting a truncated prefix."""
import ipaddress
import time
from bounded_http import read_body


def fetch(client, url, family, timeout):
    deadline = time.monotonic() + min(90, max(1, timeout * 3))
    with client.stream('GET', url, headers={'Accept-Encoding': 'identity'}) as response:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError('Public IP service requires HTTP 200')
        data = read_body(response, deadline, 256)
    address = ipaddress.ip_address(data.decode('ascii').strip())
    if address.version != family or not address.is_global or address.is_multicast or getattr(address, 'scope_id', None) is not None:
        raise ValueError('Public IP service returned invalid address')
    return address
