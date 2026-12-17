"""Strict public IP service response, without accepting a truncated prefix."""
import ipaddress
import math
import time
from bounded_http import read_body, check_budget
from cancellation import checkpoint
from probe_url import parse


def fetch(client, url, family, timeout):
    checkpoint()
    if type(family) is not int or family not in (4, 6):
        raise ValueError('Invalid public IP address family')
    if type(timeout) not in (int, float) or not 0 < timeout <= 90:
        raise ValueError('Invalid public IP timeout')
    if not math.isfinite(timeout):
        raise ValueError('Invalid public IP timeout')
    target = parse(url, https_only=True)
    deadline = time.monotonic() + min(90, max(1, timeout * 3))
    check_budget(deadline)
    with client.stream('GET', str(target), headers={'Accept-Encoding': 'identity'}) as response:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError('Public IP service requires HTTP 200')
        data = read_body(response, deadline, 256)
    check_budget(deadline)
    address = ipaddress.ip_address(data.decode('ascii').strip())
    if address.version != family or not address.is_global or address.is_multicast or getattr(address, 'scope_id', None) is not None:
        raise ValueError('Public IP service returned invalid address')
    return address
