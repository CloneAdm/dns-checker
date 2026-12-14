"""Изолированные измерения: DNS-записи, IPv4 MTU и доступность через WAN."""
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import threading

RECORD_TYPES = ('A','AAAA','MX','TXT','NS','SOA','PTR','HTTPS','SVCB','CNAME','CAA','SRV')
DEFAULT_SIZES = (32, 1200, 1372, 1400, 1452, 1472)


def record_name(name, kinds):
    """PTR по IP или полному обратному имени; остальные записи по DNS-имени."""
    import dns.name, dns.reversename
    name = name.strip()
    try: address = ipaddress.ip_address(name)
    except ValueError: address = None
    if address is not None:
        if kinds != ['PTR']: raise ValueError('Для IP выбирайте только PTR')
        return dns.reversename.from_address(str(address)).to_text()
    if not name or any(c.isspace() or ord(c)<32 for c in name) or any(c in name for c in '/:@\\'):
        raise ValueError('Введите DNS-имя без URL, например example.com')
    try: result=dns.name.from_text(name).to_text()
    except Exception as exc: raise ValueError('Некорректное DNS-имя') from exc
    if len(result)>254: raise ValueError('Слишком длинное DNS-имя')
    if 'PTR' in kinds and not result.lower().endswith(('.in-addr.arpa.','.ip6.arpa.')):
        raise ValueError('Для PTR используйте IP или обратное DNS-имя')
    return result


def record_types(raw):
    values=list(dict.fromkeys(x.strip().upper() for x in raw.split(',') if x.strip())) if isinstance(raw,str) else list(dict.fromkeys(raw))
    if not values or any(x not in RECORD_TYPES for x in values): raise ValueError('Типы: '+', '.join(RECORD_TYPES))
    return values


def records(cfg, engine, name, kinds, resolver, transport='Auto', stop=None):
    """Текстовые RDATA остаются отдельными от IP-результатов основной проверки."""
    import dns.name
    kinds=record_types(kinds); name=record_name(name,kinds)
    if resolver!='SYSTEM':resolver=engine.ip(resolver)
    r=next((x for x in cfg['Resolvers'] if x['DNS']==resolver), {'Name':resolver,'DNS':resolver,'Group':'Custom'})
    if transport not in ('Auto','UDP','TCP','DoH','DoT'):raise ValueError('Выберите один транспорт')
    result=[]; stop=stop or threading.Event()
    for kind in kinds:
        if stop.is_set():break
        q=engine.query({**cfg,'Domain':name.rstrip('.')},r,kind,transport)
        result.append(q)
    return {'Name':name,'Resolver':resolver,'Transport':transport,'Results':result,'Cancelled':stop.is_set(), 'Note':'AD — флаг резолвера, не локальная криптографическая валидация.'}


def sizes(raw):
    if isinstance(raw,str):raw=[int(x.strip()) for x in raw.split(',') if x.strip()]
    raw=list(raw)
    if not raw or len(raw)>16 or any(type(x) is not int or not 0<=x<=8972 for x in raw):raise ValueError('От 1 до 16 размеров ICMP payload, 0–8972 байт')
    return sorted(set([32,*raw]))


def mtu_command(address,payload,timeout_ms,platform=None):
    address=str(ipaddress.IPv4Address(address)); platform=platform or sys.platform
    if platform=='win32': return ['ping','-4','-n','1','-w',str(timeout_ms),'-f','-l',str(payload),address]
    if platform=='darwin': return ['ping','-n','-c','1','-W',str(timeout_ms),'-D','-s',str(payload),address]
    if platform.startswith('linux'):return ['ping','-4','-n','-c','1','-W',str(max(1,(timeout_ms+999)//1000)),'-M','do','-s',str(payload),address]
    raise ValueError('MTU: ОС не поддерживается')


def classify_ping(code, output, platform=None):
    """На Windows код 0 также бывает при ICMP unreachable: проверяем ответ."""
    platform=platform or sys.platform
    if re.search(r'fragmentation needed|frag needed|message too long|packet needs to be fragmented|packet too big|needs fragmentation|требуется фрагментац|необходима фрагментац',output,re.I):return 'FRAGMENTATION'
    if platform=='win32' and code==0 and re.search(r'\bTTL\s*[=:]\s*\d+',output,re.I):return 'OK'
    if platform!='win32' and code==0 and re.search(r'\bbytes from\b',output,re.I):return 'OK'
    if code not in (0,1) or re.search(r'unknown option|invalid option|operation not permitted|permission denied|usage:',output,re.I):return 'ERROR'
    return 'NO_REPLY'


def mtu(cfg,address,payloads=DEFAULT_SIZES,stop=None):
    address=str(ipaddress.IPv4Address(address)); payloads=sizes(payloads); stop=stop or threading.Event()
    if cfg.get('Interface'):return {'Status':'UNSUPPORTED','Note':'MTU с привязкой интерфейса не реализован; снимите привязку.'}
    if not shutil.which('ping'):return {'Status':'UNSUPPORTED','Note':'Не найдена утилита ping.'}
    rows=[]
    for size in payloads:
        if stop.is_set():break
        command=mtu_command(address,size,cfg['TimeoutMs'])
        detail=''
        try:
            p=subprocess.run(command,capture_output=True,text=True,errors='replace',env={**os.environ,'LC_ALL':'C'},timeout=cfg['TimeoutMs']/1000+3)
            output=p.stdout+'\n'+p.stderr;status=classify_ping(p.returncode,output)
            if status=='ERROR':detail=' '.join(output.split())[:300]
        except subprocess.TimeoutExpired:status='NO_REPLY'
        except OSError as exc:status='ERROR';detail=str(exc)[:300]
        rows.append({'Payload':size,'IPv4PacketBytes':size+28,'Status':status,'Detail':detail})
    good=[r['IPv4PacketBytes'] for r in rows if r['Status']=='OK']; frag=[r['IPv4PacketBytes'] for r in rows if r['Status']=='FRAGMENTATION']
    return {'IP':address,'Status':'CANCELLED' if stop.is_set() else 'MEASURED' if good else 'INCONCLUSIVE','LowerBoundBytes':max(good) if good else None,'FragmentationAtBytes':min(frag) if frag else None,'Results':rows,'Note':'Успешный пакет задаёт нижнюю границу наблюдаемого IPv4 MTU (20+8 байт заголовков без опций). Отсутствие ответа не доказывает ограничение MTU; маршруты могут меняться. Это не точный PMTUD.'}


def loopback(cfg,engine,lan,wan,port):
    """Два TCP-соединения из LAN. Внешнюю проверку пользователь делает отдельно."""
    lan=ipaddress.IPv4Address(lan); wan=ipaddress.IPv4Address(wan); port=int(port)
    private=any(lan in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
    if not private or not wan.is_global or lan==wan or not 1<=port<=65535:raise ValueError('Укажите локальный RFC1918 IPv4, публичный WAN IPv4 и порт 1–65535')
    direct=engine.tcp_check(cfg,str(lan),port); external=engine.tcp_check(cfg,str(wan),port)
    status='BOTH_OPEN' if direct['Status']==external['Status']=='OPEN' else 'POSSIBLE_LOOPBACK_ISSUE' if direct['Status']=='OPEN' else 'INCONCLUSIVE'
    return {'Status':status,'LAN':direct,'WANFromLAN':external,'Note':'TCP не подтверждает идентичность сервиса. Если LAN открыт, а WAN из LAN нет, проверьте проброс порта, firewall и WAN с независимой внешней сети. Это не доказательство проблемы NAT Loopback.'}


def result_lines(title,result,engine):
    """Таблицы лаборатории в существующей рабочей области; без изменения отчёта."""
    lines=[title,'']
    if isinstance(result,dict):
        if 'Name' in result:
            lines.extend([f"{result['Name']} · {result['Resolver']} · {result['Transport']}", ''])
            rows=[]
            for q in result['Results']:
                values=q['Records'] or {'—':None}
                for value,ttl in values.items():rows.append(dict(Type=q['Type'],Status=q['Status'],DNS_ms=q['DNS_ms'],TTL=ttl,Value=value))
            lines.extend(engine.table(rows,('Type','Status','DNS_ms','TTL','Value')).splitlines())
            for q in result['Results']:
                if q.get('Error'):lines.append(f"{q['Type']}: {q['Error']}")
        elif 'LowerBoundBytes' in result:
            lines.extend([f"{result['IP']} · {result['Status']}",f"Подтверждённая нижняя граница: {result['LowerBoundBytes']} байт",f"Сообщение о фрагментации при размере: {result['FragmentationAtBytes']} байт",''])
            lines.extend(engine.table(result['Results'],('Payload','IPv4PacketBytes','Status','Detail')).splitlines())
        elif 'LAN' in result:
            lines.extend([result['Status'],'',*engine.table([result['LAN'],result['WANFromLAN']],('IP','Port','Status','Connect_ms','Error')).splitlines()])
        elif 'Pending' in result:
            lines.append(f"Ожидающих отчётов: {result['Pending']}")
            rows=result.get('Entries',result.get('Attempts',[]))
            fields=('id','agent','profile','domain','attempts','last_error') if 'Entries' in result else ('ID','Status','Error')
            lines.extend(engine.table(rows,fields).splitlines())
        else:lines.extend(f'{k}: {v}' for k,v in result.items() if k!='Note')
        if result.get('Cancelled'):lines.append('Проверка остановлена.')
        if result.get('Note'):lines.extend(['',result['Note']])
    return lines
