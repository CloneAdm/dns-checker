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
    from public_ip_http import fetch
    rows = []
    for family, url in [(4, cfg['PublicIPv4URL']), (6, cfg['PublicIPv6URL'])]:
        checkpoint()
        start = time.monotonic()
        try:
            source = source_for(cfg['Interface'], family) if cfg.get('Interface') else ('0.0.0.0' if family == 4 else '::')
            with client(cfg['NetworkTimeout'], source, cfg.get('TLSCAFile')) as c:
                a = fetch(c, url, family, cfg['NetworkTimeout'])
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
    from web_probe import check
    return check(cfg, url, client, source_for)


def asn_lookup(cfg, address):
    """RIPEstat: ASN происхождения BGP, не обязательно интернет-провайдер клиента."""
    from cancellation import checkpoint, Cancelled
    from ripe_http import lookup
    checkpoint()
    ip=ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast or getattr(ip,'scope_id',None) is not None:return dict(IP=address,Status='SKIP')
    try:
        source=source_for(cfg['Interface'],cfg['InterfaceFamily']) if cfg.get('Interface') else None
        with client(cfg['NetworkTimeout'],source,cfg.get('TLSCAFile')) as c:
            return dict(IP=address,**lookup(c,address,cfg['NetworkTimeout']))
    except Cancelled:raise
    except Exception as e:return dict(IP=address,Status='ERROR',Error=str(e)[:400])


def route_check(cfg,address):
    from route_probe import check
    from route_history import hops
    from route_process import run as run_route
    return check(cfg,address,source_for,shutil.which,run_route,os.name,sys.platform,hops)


def pinned_https(cfg, address, hostname, port=443):
    """Проверяет именно полученный IP, сохраняя SNI и Host исходного домена."""
    from pinned_probe import check
    return check(cfg, address, hostname, port, source_for)
