"""Дополнительная проверка счётчиков и IP внешних отчётов перед сохранением."""
import ipaddress
import re
import math


def validate(report):
    from cancellation import checkpoint
    checkpoint()
    from observability import validate_report
    validate_report(report);summary=report['Summary'];rows=report['Queries'];ips=set()
    if summary['Queries']!=len(rows) or summary['Successful']!=sum(q['Status']=='OK' for q in rows):raise ValueError('Счётчики DNS не соответствуют строкам')
    if not summary['Domain'] or any(not c.isprintable() for c in summary['Domain']):raise ValueError('Некорректный домен')
    seen=set()
    for q in rows:
        checkpoint()
        for field,limit in (('DNS',128),('Type',16),('Transport',32),('Status',40),('Provider',200),('Group',64),('ActualTransport',32),('Endpoint',253)):
            value=q.get(field,'')
            if not isinstance(value,str) or len(value)>limit or any(not c.isprintable() for c in value):raise ValueError('Некорректное поле DNS '+field)
        latency=q.get('DNS_ms')
        if latency is not None and (type(latency) not in (int,float) or not 0<=latency<=1e7 or not math.isfinite(latency)):raise ValueError('Некорректная задержка DNS')
        if len(q['Records'])>256:raise ValueError('Слишком много адресов в одном ответе')
        if q['DNS']!='SYSTEM':ipaddress.ip_address(q['DNS'])
        resolver=q['DNS'] if q['DNS']=='SYSTEM' else str(ipaddress.ip_address(q['DNS']))
        key=(resolver,q['Type'],q['Transport'],q.get('ResolverPort',53))
        if key in seen:raise ValueError('Повторная DNS-строка')
        seen.add(key)
        if q['Type'] not in ('A','AAAA') or not re.fullmatch(r'[A-Z0-9_]{1,40}',q['Status']):raise ValueError('Некорректный DNS тип или статус')
        if bool(q['Records'])!=(q['Status']=='OK'):raise ValueError('DNS-ответ не согласован со статусом')
        normalized=set()
        for value,ttl in q['Records'].items():
            checkpoint()
            address=ipaddress.ip_address(value)
            if address.version!=(4 if q['Type']=='A' else 6) or ttl is not None and (type(ttl) is not int or not 0<=ttl<=4294967295):raise ValueError('Некорректный IP или TTL')
            if str(address) in normalized:raise ValueError('Повтор нормализованного IP')
            normalized.add(str(address));ips.add(str(address))
    if summary['UniqueIPs']!=len(ips):raise ValueError('Число уникальных IP не соответствует строкам')
    # Дополнительные блоки используются правилами, таблицами и сравнением.
    def rows(container,key,limit):
        value=container.get(key,[])
        if not isinstance(value,list) or len(value)>limit or any(not isinstance(row,dict) for row in value):
            raise ValueError('Некорректный блок '+key)
        return value
    for row in rows(report,'UniqueIPs',10000):
        checkpoint()
        if not isinstance(row.get('IP'),str):raise ValueError('Нет строкового IP в ICMP')
        ipaddress.ip_address(row['IP'])
        if 'Resolvers' in row and (type(row['Resolvers']) is not int or not 0<=row['Resolvers']<=10000):raise ValueError('Некорректный счётчик резолверов')
    for row in rows(report,'Ports',20000):
        checkpoint()
        if type(row.get('Port')) is not int or not 1<=row['Port']<=65535:raise ValueError('Некорректный TCP-порт')
        if 'IP' in row:
            if not isinstance(row['IP'],str):raise ValueError('Некорректный IP TCP')
            ipaddress.ip_address(row['IP'])
    network=report.get('Network',{})
    for field in ('HTTP','PinnedHTTPS','Routes','PublicIPs','ASN'):
        for row in rows(network,field,1000):
            checkpoint()
            if field=='HTTP' and row.get('HTTPStatus') is not None and (type(row['HTTPStatus']) is not int or not 100<=row['HTTPStatus']<=599):raise ValueError('Некорректный HTTP-статус')
            if field=='Routes' and ('Output' in row and not isinstance(row['Output'],str)):raise ValueError('Некорректный маршрут')
    interface=network.get('Interface','')
    if not isinstance(interface,str) or len(interface)>256 or any(not c.isprintable() for c in interface):raise ValueError('Некорректный интерфейс')
    checkpoint()
    return report
