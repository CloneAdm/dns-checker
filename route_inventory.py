"""Validate default-route records without silently discarding malformed entries."""
import ipaddress
import re
from strict_json import loads

MAX_ROUTE_ROWS = 128
MAX_ADDRESS_LENGTH = 320


def parse_address(value):
    if not isinstance(value,str) or not 1 <= len(value) <= MAX_ADDRESS_LENGTH or not value.isprintable():
        raise ValueError('Invalid network address')
    address=ipaddress.ip_address(value)
    scope=getattr(address,'scope_id',None)
    if scope is not None and (not scope.strip() or len(scope)>256):
        raise ValueError('Invalid network address scope')
    return address


def rows(raw, *, singleton=False):
    data = loads(raw)
    if singleton and isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or len(data) > MAX_ROUTE_ROWS or any(not isinstance(row, dict) for row in data):
        raise ValueError('Invalid or oversized route list')
    return data


def record(family, gateway, interface, metric):
    if type(family) is not int or family not in (4, 6):
        raise ValueError('Invalid route family')
    if not isinstance(interface, str) or not interface.strip() or not interface.isprintable() or len(interface) > 256:
        raise ValueError('Invalid route interface')
    if metric is not None and (type(metric) is not int or not 0 <= metric <= 4294967295):
        raise ValueError('Invalid route metric')
    if gateway is not None:
        if not isinstance(gateway, str):
            raise ValueError('Invalid route gateway')
        address = parse_address(gateway)
        if address.version != family:
            raise ValueError('Route gateway family mismatch')
        gateway = None if address.is_unspecified else str(ipaddress.ip_address(gateway.split('%')[0]))
    return {'Family':family,'Gateway':gateway,'Interface':interface,'Metric':metric}


def table_id(value):
    if not (type(value) is int and 0 <= value <= 4294967295 or
            isinstance(value, str) and value.strip() and value.isprintable() and len(value) <= 128):
        raise ValueError('Invalid route table')
    return value


def linux(raw, family):
    if type(family) is not int or family not in (4, 6):
        raise ValueError('Invalid route family')
    prefix = '0.0.0.0/0' if family == 4 else '::/0'
    result = []
    for row in rows(raw):
        if row.get('dst') not in ('default', prefix):
            raise ValueError('Unexpected Linux route prefix')
        if row.get('type','unicast')!='unicast':
            raise ValueError('Unsupported Linux route type')
        if 'nexthops' in row or 'via' in row or 'encap' in row or ('nhid' in row and 'gateway' not in row):
            raise ValueError('Unsupported Linux next-hop representation')
        result.append({**record(family, row.get('gateway'), row.get('dev'), row.get('metric')),
                       'Table':table_id(row.get('table','main'))})
    return result


def windows(raw):
    result = []
    for row in rows(raw, singleton=True):
        prefix = row.get('DestinationPrefix')
        if prefix not in ('0.0.0.0/0','::/0'):
            raise ValueError('Unexpected Windows route prefix')
        if not isinstance(row.get('NextHop'), str):
            raise ValueError('Missing Windows route gateway')
        result.append(record(4 if prefix == '0.0.0.0/0' else 6, row['NextHop'], row.get('InterfaceAlias'), row.get('RouteMetric')))
    return result


def macos(raw, family):
    if type(family) is not int or family not in (4,6):
        raise ValueError('Invalid route family')
    fields = {}
    for line in raw.splitlines():
        if ':' not in line:
            continue
        key, value = (part.strip() for part in line.split(':',1))
        if key in ('gateway','interface','destination','mask','flags') and key in fields:
            raise ValueError('Ambiguous macOS route')
        fields[key] = value
    defaults=('default','0.0.0.0','0.0.0.0/0') if family==4 else ('default','::','::/0')
    for key in ('destination','mask'):
        if key in fields and fields[key] not in defaults:
            raise ValueError('Unexpected macOS default route '+key)
    gateway = fields.get('gateway')
    if 'flags' in fields:
        flags=fields['flags']
        if not re.fullmatch(r'<[A-Z0-9_,]+>',flags):
            raise ValueError('Invalid macOS route flags')
        flags=set(flags[1:-1].split(','))
        if flags & {'REJECT','BLACKHOLE','HOST'} or 'UP' not in flags:
            raise ValueError('Unsupported macOS default route flags')
        if 'GATEWAY' in flags and not gateway:
            raise ValueError('Missing macOS route gateway')
    # BSD route(8) reports link#N for a directly connected route.
    if gateway is not None and re.fullmatch(r'link#[0-9]+', gateway):
        gateway = None
    return [record(family, gateway, fields.get('interface'), None)]
