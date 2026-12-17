"""Дополнительные защищённые DNS-транспорты без неявного перехода на UDP."""
import ipaddress
import math
import time
from urllib.parse import urlsplit, urlunsplit
import dns.message
import dns.query
import dns.quic
import dns.exception


def quic_probe(cfg,engine,name,kind,address,endpoint,transport='DoQ',port=None):
    from cancellation import checkpoint,Cancelled
    from dns_response import matches
    checkpoint()
    from network_lab import record_name,record_types
    kinds=record_types(kind)
    if len(kinds)!=1:raise ValueError("Выберите один тип DNS-записи")
    kind=kinds[0]; name=record_name(name,[kind]); address=str(ipaddress.ip_address(address))
    if not isinstance(endpoint,str) or any(c.isspace() or not c.isprintable() for c in endpoint):raise ValueError('Некорректный endpoint')
    if port is not None and (type(port) is not int or not 1<=port<=65535):raise ValueError('Порт 1–65535')
    if transport=='DoQ':
        import re
        host=endpoint.rstrip('.').encode('idna').decode('ascii')
        if not host or len(host)>253 or any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',x) for x in host.split('.')):raise ValueError('Укажите имя TLS-сервера, не URL')
        port=853 if port is None else port
    elif transport=='H3':
        u=urlsplit(endpoint); host=u.hostname
        if u.scheme!='https' or not host or u.username or u.password or u.fragment:raise ValueError('Требуется HTTPS URL без учётных данных')
        if port is not None and u.port is not None and port!=u.port:raise ValueError('Порты URL и параметра различаются')
        port=port if port is not None else u.port if u.port is not None else 443
        # HTTP/3 получает порт отдельным аргументом; URI authority должен совпадать.
        if u.port is None and port!=443:
            netloc=f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
            endpoint=urlunsplit((u.scheme,netloc,u.path or '/dns-query',u.query,''))
    else:raise ValueError('Выберите DoQ или H3')
    if not 1<=port<=65535:raise ValueError('Порт 1–65535')
    timeout=cfg['DnsTimeoutSeconds']
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0:raise ValueError('Некорректный срок DNS')
    result={'Name':name,'Type':kind,'DNS':address,'Endpoint':endpoint,'Transport':transport,'Port':port,'Records':{},'Status':'UNSUPPORTED'}
    if not dns.quic.have_quic:
        return {**result,'Error':'Установите дополнительный набор: uv sync --extra quic'}
    q=dns.message.make_query(name,kind,want_dnssec=cfg['Dnssec']);start=time.perf_counter();deadline=time.monotonic()+timeout
    try:
        binding={'source':engine.network_tools.source_for(cfg['Interface'],ipaddress.ip_address(address).version)} if cfg.get('Interface') else {}
        checkpoint()
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('DNS deadline exceeded')
        params=dict(timeout=remaining,port=port,verify=cfg.get('TLSCAFile') or True,**binding)
        if transport=='DoQ':r=dns.query.quic(q,address,hostname=host,**params)
        else:r=dns.query.https(q,endpoint,bootstrap_address=address,http_version=dns.query.HTTPVersion.HTTP_3,**params)
        checkpoint()
        if time.monotonic()>=deadline:raise TimeoutError('DNS deadline exceeded')
        if not matches(q,r):raise ValueError('Ответ не соответствует запросу или усечён')
        status,records,aliases=engine.extract_response(engine.load_dns(),r,kind,name.rstrip('.'))
        result.update(Status=status,Records=records,CNAME=aliases)
    except Cancelled:raise
    except (dns.exception.Timeout,TimeoutError):result.update(Status='TIMEOUT')
    except Exception as exc:result.update(Status='ERROR',Error=type(exc).__name__+': '+str(exc)[:300])
    checkpoint()
    return {**result,'DNS_ms':round((time.perf_counter()-start)*1000,3)}
