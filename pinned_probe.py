"""Connect to a selected IP while preserving a validated TLS/HTTP authority."""
import http.client
import ipaddress
import socket
import ssl
import time
from cancellation import checkpoint
from probe_url import parse


def authority(hostname, port):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid pinned HTTPS port')
    if not isinstance(hostname, str) or not hostname or any(c.isspace() or ord(c)<32 or ord(c)==127 or c in '/?#@[]\\%' for c in hostname):
        raise ValueError('Invalid pinned HTTPS host')
    if ':' in hostname:
        host = str(ipaddress.IPv6Address(hostname))
        header = '['+host+']'
    else:
        host = parse('https://'+hostname, https_only=True).raw_host.decode('ascii')
        header = host
    return host, header if port == 443 else f'{header}:{port}'


def check(cfg, address, hostname, port, source_for):
    checkpoint()
    start = time.perf_counter()
    result = dict(IP=None, Host=None, Port=port)
    try:
        if not isinstance(address, str):raise ValueError('Invalid pinned HTTPS IP')
        ip = ipaddress.ip_address(address)
        if getattr(ip,'scope_id',None) is not None:raise ValueError('Scoped pinned HTTPS IP not supported')
        address = str(ip)
        host, header = authority(hostname, port)
        result.update(IP=address, Host=host)
        source = source_for(cfg['Interface'],ip.version) if cfg.get('Interface') else None
        if cfg.get('Interface') and not source:raise ValueError('Source address unavailable')
        checkpoint()
        ctx = ssl.create_default_context(cafile=cfg.get('TLSCAFile'))
        checkpoint()
        with socket.create_connection((address,port),timeout=cfg['NetworkTimeout'],source_address=(source,0) if source else None) as raw:
            checkpoint()
            result['TCP_ms'] = round((time.perf_counter()-start)*1000,3)
            with ctx.wrap_socket(raw,server_hostname=host) as tls:
                checkpoint()
                cert=tls.getpeercert()
                result.update(TLS='OK',TLSVersion=tls.version(),Expires=cert.get('notAfter'),TLS_ms=round((time.perf_counter()-start)*1000,3))
                checkpoint()
                tls.sendall(f'HEAD / HTTP/1.1\r\nHost: {header}\r\nUser-Agent: DNS-Checker\r\nConnection: close\r\n\r\n'.encode('ascii'))
                checkpoint()
                with http.client.HTTPResponse(tls,method='HEAD') as response:
                    response.begin()
                    checkpoint()
                    result.update(HTTPStatus=response.status,Status='OK' if 200<=response.status<400 else 'HTTP_ERROR')
    except ssl.SSLCertVerificationError as exc:
        result.update(Status='CERT_ERROR',TLS='CERT_ERROR',Error=str(exc)[:400])
    except (OSError,ValueError,http.client.HTTPException) as exc:
        result.update(Status='ERROR',Error=str(exc)[:400])
    checkpoint()
    result['Elapsed_ms']=round((time.perf_counter()-start)*1000,3)
    return result
