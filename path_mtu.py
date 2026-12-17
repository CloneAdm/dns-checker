"""Ограниченный поиск наблюдаемой границы MTU без вывода из одних тайм-аутов."""
import ipaddress
import os
import shutil
import subprocess
import sys
import threading
from network_lab import mtu_command, classify_ping
from cancellation import current,Cancelled


def probe(cfg,ip,payload):
    if ip.version==4:cmd=mtu_command(str(ip),payload,cfg['TimeoutMs'])
    else:cmd=['ping','-6','-n','-c','1','-W',str(max(1,(cfg['TimeoutMs']+999)//1000)),'-M','do','-s',str(payload),str(ip)]
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,errors='replace',env={**os.environ,'LC_ALL':'C'},timeout=cfg['TimeoutMs']/1000+3)
        return classify_ping(p.returncode,p.stdout+'\n'+p.stderr)
    except subprocess.TimeoutExpired:return 'NO_REPLY'
    except OSError:return 'ERROR'


def search(cfg,address,max_packet=1500,stop=None,measure=probe):
    inherited=current.get()
    stop=stop if stop is not None else inherited
    if stop is None:stop=threading.Event()
    def stopped():return stop.is_set() or (inherited is not None and inherited.is_set())
    ip=ipaddress.ip_address(address);overhead=28 if ip.version==4 else 48
    minimum=60 if ip.version==4 else 80
    if type(max_packet) is not int or not minimum<=max_packet<=9000:raise ValueError('Некорректный верхний размер пакета (макс. 9000)')
    if stopped():return {'IP':str(ip),'Family':ip.version,'Status':'CANCELLED','LowerBoundBytes':None,'FragmentationAtBytes':None,'Results':[]}
    if cfg.get('Interface') or not shutil.which('ping') or (ip.version==6 and not sys.platform.startswith('linux')):return {'Status':'UNSUPPORTED','Note':'IPv6 PMTU только Linux/iputils; привязка интерфейса не реализована.'}
    rows=[];good=[];bad=[]
    def check(size):
        if stopped():return 'CANCELLED'
        try:status=measure(cfg,ip,size-overhead)
        except Cancelled:
            stop.set()
            return 'CANCELLED'
        if stopped():return 'CANCELLED'
        if not isinstance(status,str) or status not in ('OK','FRAGMENTATION','NO_REPLY','ERROR'):status='ERROR'
        rows.append({'PacketBytes':size,'Status':status})
        if status=='OK':good.append(size)
        elif status=='FRAGMENTATION':bad.append(size)
        return status
    baseline=check(minimum)
    if baseline=='OK' and max_packet>minimum:
        status=check(max_packet)
        # Сужаем интервал только между успешным пакетом и явным сообщением PMTU.
        while status in ('OK','FRAGMENTATION') and bad and max(good)<min(bad)-1 and len(rows)<16 and not stopped():
            status=check((max(good)+min(bad))//2)
    low=max(good,default=None);high=min(bad,default=None)
    status='CANCELLED' if stopped() else 'OBSERVED_BOUNDARY' if low is not None and high==low+1 else 'LOWER_BOUND' if low is not None else 'INCONCLUSIVE'
    return {'IP':str(ip),'Family':ip.version,'Status':status,'LowerBoundBytes':low,'FragmentationAtBytes':high,'Results':rows,'Note':'Размер включает базовые заголовки; тайм-аут не считается сообщением PMTU. Даже соседние границы — наблюдение, не гарантированное значение маршрута.'}
