"""HTTP/TLS diagnostics must respect an explicitly requested source interface."""
import datetime as dt
import math
import socket
import ssl
import time
from probe_url import parse
from cancellation import checkpoint, Cancelled


def check(cfg, url, client, source_for):
    checkpoint()
    result = {'URL': url}
    start = time.monotonic()
    try:
        u = parse(url)
    except ValueError as exc:
        return {'URL':'[invalid URL]','Status':'ERROR','Error':str(exc),'Elapsed_ms':round((time.monotonic()-start)*1000,1)}
    host = u.raw_host.decode('ascii')
    source = None
    if cfg.get('Interface'):
        try:
            source = source_for(cfg['Interface'], cfg['InterfaceFamily'])
            if not source:
                raise ValueError('Source address unavailable')
        except Cancelled:
            raise
        except Exception as exc:
            result.update(Status='ERROR', Error=str(exc)[:400], Elapsed_ms=round((time.monotonic()-start)*1000,1))
            if u.scheme == 'https':
                result['TLS'] = {'Status':'ERROR','Error':'Source interface unavailable; TLS probe not attempted'}
            return result
    checkpoint()
    try:
        with client(cfg['NetworkTimeout'], source, cfg.get('TLSCAFile')) as c:
            checkpoint()
            with c.stream('GET', str(u), headers={'User-Agent':'DNS-Checker/6'}) as r:
                result.update(Status='OK' if r.status_code<400 else 'HTTP_ERROR', HTTPStatus=r.status_code, Location=r.headers.get('location'), HTTPVersion=r.http_version)
    except Cancelled:
        raise
    except Exception as exc:
        result.update(Status='ERROR', Error=str(exc)[:400])
    checkpoint()
    result['Elapsed_ms'] = round((time.monotonic()-start)*1000,1)
    if u.scheme == 'https':
        try:
            ctx = ssl.create_default_context(cafile=cfg.get('TLSCAFile'))
            checkpoint()
            with socket.create_connection((host,u.port or 443),timeout=cfg['NetworkTimeout'],source_address=(source,0) if source else None) as s:
                checkpoint()
                with ctx.wrap_socket(s,server_hostname=host) as tls:
                    checkpoint()
                    cert=tls.getpeercert(); end=ssl.cert_time_to_seconds(cert['notAfter']); days=math.floor((end-time.time())/86400)
                    result['TLS']=dict(Status='EXPIRING' if days<cfg['TLSWarnDays'] else 'OK', Expires=dt.datetime.fromtimestamp(end,dt.timezone.utc).isoformat(), Days=days, Version=tls.version(), Issuer=cert.get('issuer'), Subject=cert.get('subject'))
        except Cancelled:
            raise
        except Exception as exc:
            result['TLS'] = {'Status':'ERROR','Error':str(exc)[:400]}
    checkpoint()
    return result
