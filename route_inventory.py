"""Validate default-route records without silently discarding malformed entries."""
import ipaddress
import re
from strict_json import loads

MAX_ROUTE_ROWS = 128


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
        address = ipaddress.ip_address(gateway)
        if address.version != family:
            raise ValueError('Route gateway family mismatch')
        gateway = None if address.is_unspecified else str(ipaddress.ip_address(gateway.split('%')[0]))
    return {'Family':family,'Gateway':gateway,'Interface':interface,'Metric':metric}


def linux(raw, family):
    return [{**record(family, row.get('gateway'), row.get('dev'), row.get('metric')), 'Table':row.get('table','main')}
            for row in rows(raw) if row.get('dst') == 'default']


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
    fields = {}
    for line in raw.splitlines():
        if ':' not in line:
            continue
        key, value = (part.strip() for part in line.split(':',1))
        if key in ('gateway','interface') and key in fields:
            raise ValueError('Ambiguous macOS route')
        fields[key] = value
    gateway = fields.get('gateway')
    # BSD route(8) reports link#N for a directly connected route.
    if gateway is not None and re.fullmatch(r'link#[0-9]+', gateway):
        gateway = None
    return [record(family, gateway, fields.get('interface'), None)]
