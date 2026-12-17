"""Экспериментальная проверка DDR DoQ: TLS и IP SAN до DNS-запроса.

Используем закрытый атрибут peer certificate aioquic 1.x; при изменении API
отказываемся от проверки, не понижаем транспорт и не меняем DNS ОС.
"""
import asyncio
import ipaddress
import ssl
import struct
import dns.message
import dns.flags


def validate_peer(tls,address,target):
    from cryptography import x509
    cert=getattr(tls,'_peer_certificate',None)
    if cert is None or getattr(tls,'alpn_negotiated',None)!='doq':raise ValueError('Нет проверенного сертификата или ALPN doq')
    san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if ipaddress.ip_address(address) not in san.get_values_for_type(x509.IPAddress):raise ValueError('Исходный IP отсутствует в SAN')
    # TLS-библиотека уже проверила имя и цепочку; дополнительно не допускаем CN-only.
    # Консервативно требуем точное DNS SAN, без CN или wildcard.
    if target.rstrip('.').casefold() not in {n.rstrip('.').casefold() for n in san.get_values_for_type(x509.DNSName)}:raise ValueError('Нет точного DNS SAN для имени DDR')


async def exchange(cfg,address,target,port,query,result):
    from cancellation import checkpoint
    checkpoint()
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration
    from cryptography import x509
    import certifi
    configuration=QuicConfiguration(is_client=True,alpn_protocols=['doq'],server_name=target,verify_mode=ssl.CERT_REQUIRED,cafile=cfg.get('TLSCAFile') or certifi.where(),idle_timeout=cfg['DnsTimeoutSeconds'])
    async with connect(address,port,configuration=configuration,wait_connected=True) as protocol:
        checkpoint()
        tls=getattr(getattr(protocol,'_quic',None),'tls',None)
        try:validate_peer(tls,address,target)
        except x509.ExtensionNotFound as exc:raise ValueError('Нет SAN') from exc
        result.update(Status='TLS_VERIFIED',TLSVersion='TLSv1.3')
        if query is None:return
        q=dns.message.make_query(query,'A');q.id=0;wire=q.to_wire()
        checkpoint()
        reader,writer=await protocol.create_stream()
        checkpoint()
        writer.write(struct.pack('!H',len(wire))+wire);writer.write_eof();await writer.drain()
        checkpoint()
        size=struct.unpack('!H',await reader.readexactly(2))[0]
        checkpoint()
        if size<12:raise ValueError('Некорректная длина DNS')
        wire=await reader.readexactly(size)
        checkpoint()
        r=dns.message.from_wire(wire)
        from dns_response import matches
        extra=await reader.read(1)
        checkpoint()
        if extra or not matches(q,r):raise ValueError('Некорректный DoQ ответ')
        checkpoint()
        result.update(Status='DNS_VERIFIED',DNSStatus=dns.rcode.to_text(r.rcode()),Note='DoQ в том же QUIC соединении; RCODE оценивается отдельно.')


def probe(cfg,address,target,port,query):
    from cancellation import checkpoint,Cancelled
    checkpoint()
    result={'Resolver':address,'Target':target,'Port':port,'ALPN':'doq','Status':'UNVERIFIED','Note':'Экспериментальная DDR DoQ; настройки ОС не изменены.'}
    if cfg.get('Interface'):return {**result,'Status':'UNSUPPORTED','Error':'Привязка интерфейса для DDR DoQ не поддерживается'}
    try:
        import aioquic
    except ImportError:return {**result,'Status':'UNSUPPORTED','Error':'Требуется uv sync --extra quic'}
    try:asyncio.run(asyncio.wait_for(exchange(cfg,address,target,port,query,result),timeout=cfg['DnsTimeoutSeconds']))
    except Cancelled:raise
    except Exception as exc:
        checkpoint()
        if result['Status']=='TLS_VERIFIED':result['Status']='DNS_ERROR'
        result['Error']=type(exc).__name__
    checkpoint()
    return result
