"""Один DoH POST в уже аутентифицированном DDR HTTP/2 соединении."""
import time
import math
from urllib.parse import urlsplit


def validate_path(path):
    if not isinstance(path,str) or not path.startswith('/') or path.startswith('//') or len(path)>2048 or any(ord(c)<33 or ord(c)>126 or c in '{}\\#' for c in path):
        raise ValueError('Нужен явный HTTP/2 путь POST без шаблона и fragment')
    import re
    if re.search(r'%(?![0-9a-fA-F]{2})',path):raise ValueError('Некорректное percent-encoding DoH')
    if any(int(x,16)<32 or int(x,16)==127 for x in re.findall(r'%([0-9a-fA-F]{2})',path)):raise ValueError('Управляющий символ в DoH пути')
    u=urlsplit(path)
    if u.scheme or u.netloc or u.fragment:raise ValueError('Недопустимый DoH путь')
    return path


def post(conn,host,port,path,wire,timeout):
    from cancellation import checkpoint
    checkpoint()
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0:raise ValueError('Некорректный срок DoH')
    deadline=time.monotonic()+timeout
    if not isinstance(wire,bytes) or not 12<=len(wire)<=16384:raise ValueError('Некорректная длина запроса DoH')
    import h2.connection,h2.config,h2.events,h2.exceptions
    path=validate_path(path)
    h=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True,header_encoding='ascii'))
    h.initiate_connection()
    from h2.settings import SettingCodes
    h.update_settings({SettingCodes.ENABLE_PUSH:0,SettingCodes.MAX_HEADER_LIST_SIZE:16384})
    stream=h.get_next_available_stream_id()
    authority=host if port==443 else f'{host}:{port}'
    h.send_headers(stream,[(':method','POST'),(':scheme','https'),(':authority',authority),(':path',path),('content-type','application/dns-message'),('accept','application/dns-message'),('content-length',str(len(wire)))])
    h.send_data(stream,wire,end_stream=True)
    body=bytearray();headers=None;received=0
    try:
        while True:
            checkpoint()
            remaining=deadline-time.monotonic()
            if remaining<=0:raise TimeoutError('Истёк срок DoH')
            conn.settimeout(remaining)
            outgoing=h.data_to_send()
            if outgoing:conn.sendall(outgoing)
            checkpoint()
            remaining=deadline-time.monotonic()
            if remaining<=0:raise TimeoutError('Истёк срок DoH')
            conn.settimeout(remaining)
            data=conn.recv(16384);received+=len(data)
            checkpoint()
            if time.monotonic()>=deadline:raise TimeoutError('Истёк срок DoH')
            if not data or received>262144:raise ValueError('Неполный или слишком большой HTTP/2 ответ')
            for event in h.receive_data(data):
                checkpoint()
                if time.monotonic()>=deadline:raise TimeoutError('Истёк срок DoH')
                if isinstance(event,(h2.events.PushedStreamReceived,h2.events.TrailersReceived)):raise ValueError('Неподдерживаемые push/trailers DoH')
                if isinstance(event,h2.events.ResponseReceived) and event.stream_id==stream:
                    if headers is not None:raise ValueError('Повторные заголовки DoH')
                    headers=event.headers
                if isinstance(event,h2.events.DataReceived) and event.stream_id==stream:
                    body.extend(event.data)
                    if len(body)>65535:raise ValueError('Слишком большой DNS ответ')
                    h.acknowledge_received_data(event.flow_controlled_length,stream)
                if isinstance(event,(h2.events.StreamReset,h2.events.ConnectionTerminated)):raise ValueError('HTTP/2 соединение прервано')
                if isinstance(event,h2.events.StreamEnded) and event.stream_id==stream:
                    def values(name):return [v for k,v in headers or [] if k==name]
                    if values(':status')!=['200'] or values('content-type')!=['application/dns-message'] or values('content-encoding') not in ([],['identity']):raise ValueError('Недопустимый HTTP статус или Content-Type')
                    lengths=values('content-length')
                    if lengths and (len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0])>5 or int(lengths[0])!=len(body)):raise ValueError('Некорректный Content-Length DoH')
                    if len(body)<12:raise ValueError('Неполный DNS ответ')
                    checkpoint()
                    if time.monotonic()>=deadline:raise TimeoutError('Истёк срок DoH')
                    return bytes(body)
    except h2.exceptions.H2Error as exc:raise ValueError('Ошибка HTTP/2') from exc
