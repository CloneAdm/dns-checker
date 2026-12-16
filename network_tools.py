"""Дополнительные сетевые измерения. Никаких изменений сетевых настроек."""
import datetime as dt
import ipaddress
import math
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

import httpx
import psutil


def interfaces():
    """Адреса интерфейсов и состояние; имя VPN не является доказательством маршрута."""
    stats = psutil.net_if_stats()
    return [dict(Name=name, Up=bool(stats.get(name) and stats[name].isup),
                 Addresses=[a.address.split('%')[0] for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)],
                 VPNHint=bool(re.search(r'tun|tap|wireguard|wg\d|vpn|utun|tailscale', name, re.I)))
            for name, addrs in psutil.net_if_addrs().items()]


def source_for(name, family):
    rows = [r for r in interfaces() if r['Name'] == name and r['Up']]
    for row in rows:
        for address in row['Addresses']:
            a = ipaddress.ip_address(address)
            if a.version == family and not (a.is_link_local or a.is_loopback or a.is_unspecified):
                return str(a)
    raise ValueError(f'Нет подходящего IPv{family} на интерфейсе {name}')


def client(timeout, source=None, ca=None):
    # Не используем прокси из окружения: иначе сравнение маршрутов теряет смысл.
    transport = httpx.HTTPTransport(local_address=source, verify=ssl.create_default_context(cafile=ca), trust_env=False)
    return httpx.Client(transport=transport, timeout=timeout, trust_env=False, follow_redirects=False)


def public_ips(cfg):
    from cancellation import checkpoint, Cancelled
    rows = []
    for family, url in [(4, cfg['PublicIPv4URL']), (6, cfg['PublicIPv6URL'])]:
        checkpoint()
        start = time.monotonic()
        deadline = start + cfg['NetworkTimeout']
        try:
            source = source_for(cfg['Interface'], family) if cfg.get('Interface') else ('0.0.0.0' if family == 4 else '::')
            with client(cfg['NetworkTimeout'], source, cfg.get('TLSCAFile')) as c:
                with c.stream('GET', url, headers={'Accept-Encoding':'identity'}) as r:
                    r.raise_for_status()
                    if r.headers.get('content-encoding','identity').lower()!='identity':
                        raise ValueError('Неожиданное сжатие ответа внешнего IP')
                    data = bytearray()
                    for chunk in r.iter_bytes(chunk_size=256):
                        checkpoint()
                        if time.monotonic()>=deadline:raise TimeoutError('Истёк бюджет внешнего IP')
                        data.extend(chunk)
                        if len(data)>256:raise ValueError('Слишком большой ответ внешнего IP')
                    checkpoint()
                    if time.monotonic()>=deadline:raise TimeoutError('Истёк бюджет внешнего IP')
                    a = ipaddress.ip_address(data.decode('ascii').strip())
                    if a.version != family or not a.is_global:
                        raise ValueError('Сервис не вернул глобальный адрес требуемого семейства')
            rows.append(dict(Family=family, IP=str(a), Status='OK', Service=url, Source=source))
        except Cancelled:
            raise
        except Exception as e:
            rows.append(dict(Family=family, IP=None, Status='ERROR', Error=str(e)[:400], Service=url))
        rows[-1]['Elapsed_ms'] = round((time.monotonic()-start)*1000, 1)
    return rows


def nat_assessment(wan, public):
    """WAN берётся у пользователя, а не из LAN-адреса компьютера."""
    if not wan or not public:
        return dict(Status='INCONCLUSIVE', Detail='Нужны WAN IPv4 роутера и измеренный внешний IPv4.')
    a,b = map(ipaddress.IPv4Address, (wan, public))
    if a in ipaddress.ip_network('100.64.0.0/10'):
        return dict(Status='CGNAT_LIKELY', Detail='WAN в диапазоне RFC 6598; вероятен NAT оператора, но возможна VPN или иная схема.')
    if a == b and a.is_global:
        return dict(Status='PUBLIC_MATCH', Detail='WAN совпадает с внешним IPv4; признаков трансляции адреса нет.')
    if not a.is_global:
        return dict(Status='UPSTREAM_NAT_LIKELY', Detail='WAN не глобальный; возможны двойной NAT или CGNAT.')
    return dict(Status='DIFFERENT', Detail='WAN отличается от внешнего IP: проверьте VPN, NAT и маршрутизацию.')


def web_check(cfg, url):
    from cancellation import checkpoint,Cancelled
    checkpoint()
    from urllib.parse import urlsplit
    u=urlsplit(url); result=dict(URL=url); start=time.monotonic()
    source=None
    if cfg.get('Interface'):
        try:source=source_for(cfg['Interface'],cfg['InterfaceFamily'])
        except Cancelled:raise
        except Exception as e:
            result.update(Status='ERROR',Error=str(e)[:400],Elapsed_ms=round((time.monotonic()-start)*1000,1))
            if u.scheme=='https':result['TLS']=dict(Status='SKIP',Error='Не удалось привязать интерфейс')
            return result
    checkpoint()
    try:
        with client(cfg['NetworkTimeout'], source, cfg.get('TLSCAFile')) as c:
            with c.stream('GET',url,headers={'User-Agent':'DNS-Checker/6'}) as r:
                result.update(Status='OK' if r.status_code<400 else 'HTTP_ERROR', HTTPStatus=r.status_code, Location=r.headers.get('location'), HTTPVersion=r.http_version)
    except Cancelled:raise
    except Exception as e:
        result.update(Status='ERROR', Error=str(e)[:400])
    checkpoint()
    result['Elapsed_ms']=round((time.monotonic()-start)*1000,1)
    if u.scheme=='https':
        try:
            ctx=ssl.create_default_context(cafile=cfg.get('TLSCAFile'))
            with socket.create_connection((u.hostname,u.port or 443),timeout=cfg['NetworkTimeout'],source_address=(source,0) if source else None) as s:
                with ctx.wrap_socket(s,server_hostname=u.hostname) as tls:
                    cert=tls.getpeercert(); end=ssl.cert_time_to_seconds(cert['notAfter']); days=math.floor((end-time.time())/86400)
                    result['TLS']=dict(Status='EXPIRING' if days<cfg['TLSWarnDays'] else 'OK', Expires=dt.datetime.fromtimestamp(end,dt.timezone.utc).isoformat(), Days=days, Version=tls.version(), Issuer=cert.get('issuer'), Subject=cert.get('subject'))
        except Cancelled:raise
        except Exception as e: result['TLS']=dict(Status='ERROR',Error=str(e)[:400])
    checkpoint()
    return result


def asn_lookup(cfg, address):
    """RIPEstat: ASN происхождения BGP, не обязательно интернет-провайдер клиента."""
    if not ipaddress.ip_address(address).is_global: return dict(IP=address,Status='SKIP')
    try:
        source=source_for(cfg['Interface'],cfg['InterfaceFamily']) if cfg.get('Interface') else None
        with client(cfg['NetworkTimeout'],source, cfg.get('TLSCAFile')) as c:
            r=c.get('https://stat.ripe.net/data/network-info/data.json',params={'resource':address}); r.raise_for_status(); data=r.json()['data']
            holders=[]
            for a in data.get('asns',[])[:5]:
                try:
                    r=c.get('https://stat.ripe.net/data/as-overview/data.json',params={'resource':a}); r.raise_for_status(); holders.append(dict(ASN=str(a),Holder=r.json()['data'].get('holder')))
                except (httpx.HTTPError, ValueError, KeyError): holders.append(dict(ASN=str(a),Holder=None))
            return dict(IP=address,Status='OK' if holders else 'NO_RECORDS',Prefix=data.get('prefix'),ASNs=holders)
    except Exception as e: return dict(IP=address,Status='ERROR',Error=str(e)[:400])


def route_check(cfg,address):
    a=ipaddress.ip_address(address); hops=cfg['RouteHops']; timeout=cfg['NetworkTimeout']; source=None
    try:
        if cfg.get('Interface'): source=source_for(cfg['Interface'],a.version)
        if cfg['RouteMode']=='MTR' and not shutil.which('mtr'): return dict(IP=address,Status='UNAVAILABLE',Detail='Установите MTR или выберите Traceroute.')
        if cfg['RouteMode']=='MTR':
            args=['mtr','--report','--json','--no-dns','--report-cycles',str(cfg['RouteCycles']),'--max-ttl',str(hops),'-4' if a.version==4 else '-6']
            if source: args+=['--address',source]
        elif os.name=='nt' and shutil.which('tracert'):
            if source and a.version==4: return dict(IP=address,Status='UNSUPPORTED',Detail='tracert Windows не поддерживает привязку IPv4.')
            args=['tracert','-d','-h',str(hops),'-w',str(timeout*1000),'-4' if a.version==4 else '-6']
            if source: args+=['-S',source]
        elif shutil.which('traceroute6' if sys.platform=='darwin' and a.version==6 else 'traceroute'):
            exe='traceroute6' if sys.platform=='darwin' and a.version==6 else 'traceroute'
            args=[exe,'-n','-m',str(hops),'-q','1','-w',str(timeout)]
            if sys.platform!='darwin': args+=['-4' if a.version==4 else '-6']
            if source: args+=['-s',source]
        else: return dict(IP=address,Status='UNAVAILABLE',Detail='Установите traceroute или mtr.')
        p=subprocess.run(args+[address],capture_output=True,text=True,errors='replace',timeout=cfg['RouteBudget'],env={**os.environ,'LC_ALL':'C'})
        result=dict(IP=address,Status='OK' if p.returncode==0 else 'ERROR',Tool=args[0],ExitCode=p.returncode,Output=(p.stdout+'\n'+p.stderr)[-20000:])
        from route_history import hops
        result['Hops']=hops(result)
        return result
    except (OSError,subprocess.SubprocessError,ValueError) as e: return dict(IP=address,Status='ERROR',Error=str(e)[:400])


def pinned_https(cfg, address, hostname, port=443):
    """Проверяет именно полученный IP, сохраняя SNI и Host исходного домена."""
    import http.client
    address = str(ipaddress.ip_address(address))
    result = dict(IP=address, Host=hostname, Port=port)
    start = time.perf_counter()
    try:
        source = source_for(cfg['Interface'], ipaddress.ip_address(address).version) if cfg.get('Interface') else None
        ctx = ssl.create_default_context(cafile=cfg.get('TLSCAFile'))
        with socket.create_connection((address, port), timeout=cfg['NetworkTimeout'], source_address=(source, 0) if source else None) as raw:
            result['TCP_ms'] = round((time.perf_counter()-start)*1000, 3)
            with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                result['TLS'] = 'OK'
                result['TLSVersion'] = tls.version()
                result['Expires'] = cert.get('notAfter')
                result['TLS_ms'] = round((time.perf_counter()-start)*1000, 3)
                host_header = hostname if port == 443 else f'{hostname}:{port}'
                tls.sendall(f'HEAD / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: DNS-Checker\r\nConnection: close\r\n\r\n'.encode('ascii'))
                with http.client.HTTPResponse(tls, method='HEAD') as response:
                    response.begin()
                    result.update(HTTPStatus=response.status, Status='OK' if 200<=response.status<400 else 'HTTP_ERROR')
    except ssl.SSLCertVerificationError as e:
        result.update(Status='CERT_ERROR', TLS='CERT_ERROR', Error=str(e)[:400])
    except (OSError, ValueError, http.client.HTTPException) as e:
        result.update(Status='ERROR', Error=str(e)[:400])
    result['Elapsed_ms'] = round((time.perf_counter()-start)*1000, 3)
    return result
