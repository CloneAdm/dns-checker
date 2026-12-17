"""Обнаружение SVCB согласно RFC 9462; непроверенные кандидаты не применяются."""
import ipaddress
import math
import time
import dns.message
import dns.rdatatype
import dns.name
import dns.flags
import dns.rdtypes.svcbbase as svc


def candidates(response):
    owner=dns.name.from_text('_dns.resolver.arpa.'); rows=[]
    if response.rcode() or response.flags & dns.flags.TC:return {'Status':'INCONCLUSIVE','Candidates':[]}
    for rr in response.answer:
        if rr.name!=owner or rr.rdtype!=dns.rdatatype.SVCB or rr.rdclass!=1:continue
        for record in rr:
            if len(rows)>=32:break
            p=record.params
            mandatory=p.get(svc.ParamKey.MANDATORY)
            supported={svc.ParamKey.ALPN,svc.ParamKey.PORT,svc.ParamKey.IPV4HINT,svc.ParamKey.IPV6HINT,svc.ParamKey.DOHPATH,svc.ParamKey.NO_DEFAULT_ALPN}
            unknown=bool(mandatory and any(k not in supported or k not in p for k in mandatory.keys))
            alpns=[a.decode('ascii','replace') for a in p[svc.ParamKey.ALPN].ids] if svc.ParamKey.ALPN in p else []
            path=p.get(svc.ParamKey.DOHPATH)
            # Только протоколы, которые лаборатория может диагностировать.
            # HTTP требует явно объявленный путь; AliasMode не раскрываем.
            usable=any(a in ('dot','doq') or a in ('h2','h3') and path is not None for a in alpns)
            rows.append({'Priority':record.priority,'Target':record.target.to_text(),'ALPN':alpns,'Port':p[svc.ParamKey.PORT].port if svc.ParamKey.PORT in p else None,'DoHPath':path.to_text() if path else None,'Hints':[str(a) for key in (svc.ParamKey.IPV4HINT,svc.ParamKey.IPV6HINT) for a in getattr(p.get(key),'addresses',())],'Status':'UNSUPPORTED' if unknown or record.priority==0 or not usable else 'UNVERIFIED'})
        if len(rows)>=32:break
    return {'Status':'CANDIDATES' if rows else 'NOT_OBSERVED','Candidates':sorted(rows,key=lambda r:r['Priority']),'Note':'Только обнаружение; не проверены IP SAN и TLS, автоматическая смена DNS запрещена.'}


def probe(cfg,engine,resolver):
    from cancellation import checkpoint,Cancelled
    checkpoint()
    if resolver!='SYSTEM':resolver=str(ipaddress.ip_address(resolver))
    entry={'DNS':resolver,'Name':resolver,'Group':'Custom'}
    q=dns.message.make_query('_dns.resolver.arpa.','SVCB')
    try:
        r,_,_=engine.exchange(engine.load_dns(),q,entry,'Auto',cfg['DnsTimeoutSeconds'],cfg)
        checkpoint()
        from dns_response import matches
        if not matches(q,r):raise ValueError('Несоответствие ответа')
        return candidates(r)
    except Cancelled:raise
    except Exception as exc:return {'Status':'INCONCLUSIVE','Candidates':[],'Error':type(exc).__name__}


def verify_tls(cfg,resolver,target,port=853,alpn='dot',query=None,path=None):
    """Проверяем только явно указанный исходный IP: без доверия подсказкам адресов.

    TLS identity is not a DNS transaction or permission to change OS settings.
    """
    from cancellation import checkpoint
    checkpoint()
    import socket,ssl
    timeout=cfg['DnsTimeoutSeconds']
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0:raise ValueError('Некорректный срок DDR')
    if not isinstance(target,str):raise ValueError('Нужно имя TLS')
    from network_tools import source_for
    address=str(ipaddress.ip_address(resolver))
    import re
    name=target.rstrip('.').encode('idna').decode('ascii')
    if not name or len(name)>253 or any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',label) for label in name.split('.')) or name.lower().endswith('resolver.arpa') or type(port) is not int or not 1<=port<=65535 or alpn not in ('dot','h2','doq'):
        raise ValueError('Нужны имя TLS, порт и ALPN dot/h2/doq')
    if query is not None:
        if alpn=='h2':
            from ddr_http import validate_path
            validate_path(path)
        elif path is not None:raise ValueError('Путь допустим только для DoH')
        from network_lab import record_name
        query=record_name(query,['A'])
    if query is None and path is not None:raise ValueError('Путь требует DNS-запроса')
    if alpn=='doq':
        from ddr_quic import probe
        return probe(cfg,address,name,port,query)
    context=ssl.create_default_context(cafile=cfg.get('TLSCAFile') or None)
    context.hostname_checks_common_name=False
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols([alpn])
    binding=(source_for(cfg['Interface'],ipaddress.ip_address(address).version),0) if cfg.get('Interface') else None
    result={'Resolver':address,'Target':name,'Port':port,'ALPN':alpn,'Status':'UNVERIFIED','Note':'Только TLS к исходному IP, без проверки DNS-запроса и без изменения настроек.'}
    deadline=time.monotonic()+timeout
    def remaining():
        checkpoint()
        left=deadline-time.monotonic()
        if left<=0:raise TimeoutError('Истёк общий срок DDR')
        return left
    try:
        with socket.create_connection((address,port),timeout=remaining(),source_address=binding) as raw:
            raw.settimeout(remaining())
            with context.wrap_socket(raw,server_hostname=name) as conn:
                remaining()
                cert=conn.getpeercert(); negotiated=conn.selected_alpn_protocol()
                ips={ipaddress.ip_address(value) for kind,value in cert.get('subjectAltName',()) if kind=='IP Address'}
                if ipaddress.ip_address(address) not in ips:raise ValueError('Исходный IP отсутствует в SAN')
                if negotiated!=alpn:raise ValueError('ALPN не согласован')
                remaining()
                result.update(Status='TLS_VERIFIED',TLSVersion=conn.version())
                if query is not None:
                    import struct
                    from leak_tcp import read_exact
                    q=dns.message.make_query(query,'A')
                    if alpn=='h2':
                        from ddr_http import post
                        q.id=0
                        response=dns.message.from_wire(post(conn,name,port,path,q.to_wire(),remaining()))
                    else:
                        wire=q.to_wire();conn.settimeout(remaining());conn.sendall(struct.pack('!H',len(wire))+wire)
                        remaining()
                        size=struct.unpack('!H',read_exact(conn,2,deadline))[0]
                        if size<12:raise ValueError('Некорректная длина DNS-пакета')
                        response=dns.message.from_wire(read_exact(conn,size,deadline))
                    remaining()
                    from dns_response import matches
                    if not matches(q,response):raise ValueError('Нет полного соответствующего DNS-ответа')
                    result.update(Status='DNS_VERIFIED',DNSStatus=dns.rcode.to_text(response.rcode()),Note='Подтверждена DNS-транзакция в том же TLS-соединении; RCODE оценивается отдельно. Настройки ОС не изменены.')
                remaining()
                return result
    except (OSError,ValueError,EOFError,ImportError,dns.exception.DNSException) as exc:
        checkpoint()
        if query is not None and result['Status']=='TLS_VERIFIED':result['Status']='DNS_ERROR'
        return {**result,'Error':str(exc)[:300]}
