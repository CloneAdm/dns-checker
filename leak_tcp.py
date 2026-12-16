"""Ограниченный TCP-наблюдатель контрольного имени (без рекурсии и постоянного сервиса)."""
import ipaddress
import socket
import struct
import time
from leak_lab import challenge, reply


def read_exact(sock,n,deadline):
    from cancellation import checkpoint
    checkpoint()
    data=bytearray()
    while len(data)<n:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('Истекло окно TCP')
        sock.settimeout(remaining)
        chunk=sock.recv(n-len(data))
        checkpoint()
        if time.monotonic()>=deadline:raise TimeoutError('Истекло окно TCP')
        if not chunk:raise EOFError('Неполный DNS-пакет')
        data.extend(chunk)
    return bytes(data)


def observe(zone,nonce,listen='127.0.0.1',port=5353,seconds=60,ready=lambda name:None,ns=None,stop=None):
    name=challenge(zone,nonce); ip=ipaddress.ip_address(listen)
    if not ip.is_loopback:raise ValueError('Экспериментальный TCP-наблюдатель доступен только на loopback; для внешней зоны используйте полноценный авторитетный сервер.')
    if not 1<=port<=65535 or not 1<=seconds<=180:raise ValueError('Недопустимый порт или время')
    from cancellation import current,Cancelled
    if stop is None:stop=current.get()
    note='Локальный TCP-тест; видимые источники не доказывают отсутствие утечки.'
    if stop is not None and stop.is_set():return {'Name':name,'Observations':[],'Cancelled':True,'Note':note}
    rows=[]; deadline=time.monotonic()+seconds; count=0
    with socket.socket(socket.AF_INET6 if ip.version==6 else socket.AF_INET,socket.SOCK_STREAM) as server:
        server.bind((str(ip),port));server.listen(8);ready(name)
        while count<100 and time.monotonic()<deadline and not (stop and stop.is_set()):
            server.settimeout(max(.001,min(.2,deadline-time.monotonic())))
            try:conn,peer=server.accept()
            except socket.timeout:continue
            count+=1
            with conn:
                limit=min(deadline,time.monotonic()+1)
                try:
                    n=struct.unpack('!H',read_exact(conn,2,limit))[0]
                    if not 12<=n<=4096:continue
                    result,row=reply(read_exact(conn,n,limit),zone,nonce,peer,ns)
                    if stop is not None and stop.is_set():break
                    if result is not None:
                        conn.settimeout(max(.001,limit-time.monotonic()));conn.sendall(struct.pack('!H',len(result))+result)
                        if row:rows.append({**row,'Transport':'TCP'})
                except Cancelled:
                    if stop is not None and stop.is_set():break
                    raise
                except (OSError,EOFError):continue
    return {'Name':name,'Observations':rows,'Cancelled':bool(stop is not None and stop.is_set()),'Note':note}
