"""Локальные снимки до/после VPN. Никаких переключений интерфейсов."""
import datetime as dt
import json
import os
from pathlib import Path


def capture(path):
    from cancellation import checkpoint
    checkpoint()
    path = Path(path)
    if path.exists() or path.is_symlink():raise FileExistsError(path)
    from local_network import inventory
    data = {'Schema':1,'CapturedUTC':dt.datetime.now(dt.timezone.utc).isoformat(),'Network':inventory()}
    import tempfile
    validate_network(data['Network'])
    fd,tmp=tempfile.mkstemp(prefix='.network-',suffix='.partial',dir=path.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as handle:
            json.dump(data,handle,ensure_ascii=False,indent=2,allow_nan=False)
            handle.flush();os.fsync(handle.fileno())
        load(tmp)
        checkpoint()
        os.link(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
    return {'Status':'SAVED','Path':str(path),'NetworkStatus':data['Network']['Status']}


def load(path):
    path=Path(path)
    from strict_json import read_file
    data=read_file(path,1_000_000)
    if not isinstance(data,dict) or type(data.get('Schema')) is not int or data['Schema']!=1 or not isinstance(data.get('Network'),dict):raise ValueError('Неизвестный формат снимка')
    if 'CapturedUTC' in data:
        value=data['CapturedUTC']
        if not isinstance(value,str) or len(value)>64:raise ValueError('Некорректное время снимка')
        try:stamp=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
        except ValueError as exc:raise ValueError('Некорректное время снимка') from exc
        if stamp.tzinfo is None or stamp.utcoffset() is None:raise ValueError('Время снимка без часового пояса')
    validate_network(data['Network'])
    return data


def validate_network(data):
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(data,dict):raise ValueError('Некорректная сеть')
    for k in ('Interfaces','DefaultRoutes','SystemDNS'):
        if not isinstance(data.get(k),list) or len(data[k])>1000:raise ValueError('Некорректный блок '+k)
    if 'Status' in data and data['Status'] not in ('OK','PARTIAL'):raise ValueError('Некорректный статус сети')
    if 'Errors' in data and (not isinstance(data['Errors'],list) or len(data['Errors'])>1000 or any(not isinstance(v,str) or len(v)>512 or not v.isprintable() for v in data['Errors'])):raise ValueError('Некорректные ошибки сети')
    if data.get('Status')=='OK' and data.get('Errors'):raise ValueError('Статус сети не согласован с ошибками')
    import ipaddress
    names=set();total_addresses=0
    for row in data['Interfaces']:
        checkpoint()
        if not isinstance(row,dict) or not isinstance(row.get('Name'),str) or not row['Name'].strip() or not row['Name'].isprintable() or len(row['Name'])>256 or row['Name'] in names or type(row.get('Up')) is not bool or not isinstance(row.get('Addresses'),list) or any(not isinstance(x,str) for x in row['Addresses']):raise ValueError('Некорректный интерфейс')
        if len(row['Addresses'])>1000:raise ValueError('Слишком много IP интерфейса')
        total_addresses+=len(row['Addresses'])
        if total_addresses>10000:raise ValueError('Слишком много IP снимка')
        for value in row['Addresses']:
            checkpoint();ipaddress.ip_address(value)
        names.add(row['Name'])
    if any(not isinstance(x,str) for x in data['SystemDNS']) or any(not isinstance(x,dict) for x in data['DefaultRoutes']):raise ValueError('Некорректный DNS или маршрут')
    for value in data['SystemDNS']:
        checkpoint();ipaddress.ip_address(value)
    for row in data['DefaultRoutes']:
        checkpoint()
        family=row.get('Family');gateway=row.get('Gateway');interface=row.get('Interface');metric=row.get('Metric')
        if type(family) is not int or family not in (4,6) or not isinstance(interface,str) or not interface or len(interface)>256 or not interface.isprintable():raise ValueError('Некорректный маршрут')
        if gateway is not None and (not isinstance(gateway,str) or ipaddress.ip_address(gateway).version!=family):raise ValueError('Некорректный шлюз')
        if metric is not None and (type(metric) is not int or not 0<=metric<=4294967295):raise ValueError('Некорректная метрика маршрута')
        table=row.get('Table','main')
        if not (type(table) is int and 0<=table<=4294967295 or isinstance(table,str) and 1<=len(table)<=64 and table.isprintable()):raise ValueError('Некорректная таблица маршрута')
    checkpoint()


def compare(left,right):
    from cancellation import checkpoint
    checkpoint()
    if not all(isinstance(v,dict) and isinstance(v.get('Network'),dict) for v in (left,right)):raise ValueError('Некорректный сетевой снимок')
    a,b=left['Network'],right['Network']
    validate_network(a);validate_network(b)
    import ipaddress
    def norm(value):return str(ipaddress.ip_address(value))
    def indexed(data):
        return {r['Name']:{'Up':r['Up'],'Addresses':sorted({norm(x) for x in r['Addresses']})} for r in data['Interfaces']}
    def routes(data):
        return {json.dumps({'Family':r['Family'],'Interface':r['Interface'],'Gateway':norm(r['Gateway']) if r.get('Gateway') else None,'Metric':r.get('Metric'),**({'Table':r['Table']} if 'Table' in r else {})},sort_keys=True,ensure_ascii=False) for r in data['DefaultRoutes']}
    x,y=indexed(a),indexed(b);ra,rb=routes(a),routes(b)
    changes=[{'Name':k,'Before':x.get(k),'After':y.get(k)} for k in sorted(x.keys()|y.keys()) if x.get(k)!=y.get(k)]
    dns_a,dns_b=([norm(x) for x in d['SystemDNS']] for d in (a,b))
    def metric_index(values):
        result={}
        for raw in values:
            checkpoint()
            row=json.loads(raw);metric=row.pop('Metric');key=json.dumps(row,sort_keys=True,ensure_ascii=False)
            result.setdefault(key,set()).add(metric)
        return result
    ma,mb=metric_index(ra),metric_index(rb)
    metric_changes=[{'Route':json.loads(k),'Before':next(iter(ma[k])),'After':next(iter(mb[k]))} for k in sorted(ma.keys()&mb.keys()) if len(ma[k])==len(mb[k])==1 and ma[k]!=mb[k]]
    checkpoint()
    return {'RouteMetricChanges':metric_changes,'Interfaces':changes,'DNSAdded':sorted(set(dns_b)-set(dns_a)),'DNSRemoved':sorted(set(dns_a)-set(dns_b)),'DNSOrderChanged':dns_a!=dns_b,'RoutesAdded':[json.loads(v) for v in sorted(rb-ra)],'RoutesRemoved':[json.loads(v) for v in sorted(ra-rb)],'Partial':a.get('Status')!='OK' or b.get('Status')!='OK','Note':'Различия локальной конфигурации, не доказательство маршрута трафика или утечки DNS.'}
