"""Локальные снимки до/после VPN. Никаких переключений интерфейсов."""
import datetime as dt
import json
import os
import ipaddress
from pathlib import Path
from route_inventory import parse_address

MAX_NETWORK_ADDRESSES = 10_000
MAX_SNAPSHOT_BYTES = 1_000_000


def write_snapshot(handle,data):
    from cancellation import checkpoint
    total=0
    encoder=json.JSONEncoder(ensure_ascii=False,indent=2,allow_nan=False)
    for chunk in encoder.iterencode(data):
        checkpoint()
        # Avoid allocating an encoded copy of a string already over budget.
        if len(chunk)>MAX_SNAPSHOT_BYTES-total:raise ValueError('JSON-файл слишком большой')
        raw=chunk.encode('utf-8')
        total+=len(raw)
        if total>MAX_SNAPSHOT_BYTES:raise ValueError('JSON-файл слишком большой')
        handle.write(raw)
    checkpoint()


def capture(path):
    from cancellation import checkpoint
    checkpoint()
    path = Path(path)
    import tempfile
    if path.exists() or path.is_symlink():raise FileExistsError(path)
    from local_network import inventory
    data = {'Schema':1,'CapturedUTC':dt.datetime.now(dt.timezone.utc).isoformat(),'Network':inventory()}
    validate_saved_snapshot(data, require_metadata=True)
    checkpoint()
    fd,tmp=tempfile.mkstemp(prefix='.network-',suffix='.partial',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as handle:
            write_snapshot(handle,data)
            handle.flush();os.fsync(handle.fileno())
        load(tmp)
        checkpoint()
        os.link(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
    return {'Status':'SAVED','Path':str(path),'NetworkStatus':data['Network']['Status']}


def load(path):
    path=Path(path)
    from strict_json import read_file
    data=read_file(path,MAX_SNAPSHOT_BYTES)
    validate_saved_snapshot(data)
    from cancellation import checkpoint
    checkpoint()
    return data


def validate_saved_snapshot(data, *, require_metadata=False):
    if not isinstance(data,dict) or type(data.get('Schema')) is not int or data['Schema']!=1 or not isinstance(data.get('Network'),dict):raise ValueError('Неизвестный формат снимка')
    network=data['Network']
    if (require_metadata or 'Status' in network) and network.get('Status') not in ('OK','PARTIAL'):raise ValueError('Некорректный статус снимка сети')
    validate_network(network)
    if not require_metadata and 'CapturedUTC' not in data:return
    stamp=data.get('CapturedUTC')
    if not isinstance(stamp,str) or len(stamp)>64:raise ValueError('Некорректное время снимка сети')
    try:
        parsed=dt.datetime.fromisoformat(stamp[:-1]+'+00:00' if stamp.endswith('Z') else stamp)
        if parsed.utcoffset()!=dt.timedelta(0):raise ValueError('Expected UTC')
    except ValueError as exc:raise ValueError('Некорректное время снимка сети') from exc


def validate_network(data):
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(data,dict):raise ValueError('Некорректная сеть')
    for k in ('Interfaces','DefaultRoutes','SystemDNS'):
        if not isinstance(data.get(k),list) or len(data[k])>1000:raise ValueError('Некорректный блок '+k)
    import ipaddress
    names=set()
    address_count=len(data['SystemDNS'])
    if address_count>MAX_NETWORK_ADDRESSES:raise ValueError('Превышен общий бюджет IP сети')
    for row in data['Interfaces']:
        checkpoint()
        if not isinstance(row,dict) or not isinstance(row.get('Name'),str) or not row['Name'].strip() or not row['Name'].isprintable() or len(row['Name'])>256 or row['Name'] in names or type(row.get('Up')) is not bool or not isinstance(row.get('Addresses'),list):raise ValueError('Некорректный интерфейс')
        if len(row['Addresses'])>1000:raise ValueError('Слишком много IP интерфейса')
        address_count+=len(row['Addresses'])
        if address_count>MAX_NETWORK_ADDRESSES:raise ValueError('Превышен общий бюджет IP сети')
        for value in row['Addresses']:
            checkpoint()
            parse_address(value)
        names.add(row['Name'])
    if any(not isinstance(x,str) for x in data['SystemDNS']) or any(not isinstance(x,dict) for x in data['DefaultRoutes']):raise ValueError('Некорректный DNS или маршрут')
    for value in data['SystemDNS']:
        checkpoint()
        parse_address(value)
    for row in data['DefaultRoutes']:
        checkpoint()
        canonical_route(row)
    checkpoint()


def canonical_route(row):
    if not isinstance(row,dict):raise ValueError('Некорректный маршрут')
    family=row.get('Family');gateway=row.get('Gateway');interface=row.get('Interface');metric=row.get('Metric')
    if type(family) is not int or family not in (4,6) or not isinstance(interface,str) or not interface.strip() or not interface.isprintable() or len(interface)>256:
        raise ValueError('Некорректный маршрут')
    if gateway is not None:
        if not isinstance(gateway,str):raise ValueError('Некорректный шлюз')
        address=parse_address(gateway)
        if address.version!=family:raise ValueError('Некорректный шлюз')
        # The interface is already part of the route identity; zone spelling is not.
        address=ipaddress.ip_address(str(address).split('%',1)[0])
        gateway=None if address.is_unspecified else str(address)
    if metric is not None and (type(metric) is not int or not 0<=metric<=4294967295):
        raise ValueError('Некорректная метрика маршрута')
    result={'Family':family,'Gateway':gateway,'Interface':interface,'Metric':metric}
    if 'Table' in row:
        from route_inventory import table_id
        try:result['Table']=table_id(row['Table'])
        except ValueError as exc:raise ValueError('Некорректная таблица маршрута') from exc
    return result


def compare(left,right):
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(left,dict) or not isinstance(right,dict):raise ValueError('Некорректный снимок сети')
    a,b=left.get('Network'),right.get('Network')
    validate_network(a);checkpoint();validate_network(b);checkpoint()
    import ipaddress
    def norm(value):
        checkpoint()
        return str(parse_address(value))
    def indexed(data):
        return {r['Name']:{'Up':r['Up'],'Addresses':sorted({norm(x) for x in r['Addresses']})} for r in data['Interfaces']}
    def routes(data):
        result=set()
        for r in data['DefaultRoutes']:
            checkpoint()
            result.add(json.dumps(canonical_route(r),sort_keys=True,ensure_ascii=False))
        return result
    x,y=indexed(a),indexed(b);ra,rb=routes(a),routes(b)
    changes=[{'Name':k,'Before':x.get(k),'After':y.get(k)} for k in sorted(x.keys()|y.keys()) if x.get(k)!=y.get(k)]
    dns_a,dns_b=([norm(x) for x in d['SystemDNS']] for d in (a,b))
    checkpoint()
    return {'Interfaces':changes,'DNSAdded':sorted(set(dns_b)-set(dns_a)),'DNSRemoved':sorted(set(dns_a)-set(dns_b)),'DNSOrderChanged':dns_a!=dns_b,'RoutesAdded':[json.loads(v) for v in sorted(rb-ra)],'RoutesRemoved':[json.loads(v) for v in sorted(ra-rb)],'Partial':a.get('Status')!='OK' or b.get('Status')!='OK' or any('Schema' in item and 'CapturedUTC' not in item for item in (left,right)),'Note':'Различия локальной конфигурации, не доказательство маршрута трафика или утечки DNS.'}
