"""Сопоставление уникального запроса с наблюдениями собственного авторитетного сервера.

Минимальный одноразовый UDP-наблюдатель не является полноценным DNS-сервером.
Развёртывание требует делегированной тестовой зоны и явного согласия владельца.
"""
import ipaddress
import re
import secrets
import socket
import time
import dns.message
import dns.name
import dns.flags
import dns.rcode
import dns.rdatatype
import dns.rrset


def challenge(zone,nonce=None):
    zone=dns.name.from_text(zone)
    if zone==dns.name.root or len(zone.labels)<3:raise ValueError('Используйте собственную тестовую подзону')
    nonce=nonce or secrets.token_hex(16)
    if not re.fullmatch('[0-9a-f]{32}',nonce):raise ValueError('Nonce: 32 строчных шестнадцатеричных символа')
    return 'probe-'+nonce+'.'+zone.to_text()


def reply(wire,zone,nonce,peer,ns=None):
    """Только контрольное имя и служебные записи собственной зоны, без рекурсии."""
    try:q=dns.message.from_wire(wire)
    except Exception:return None,None
    if q.flags & dns.flags.QR or q.opcode()!=0 or len(q.question)!=1:return None,None
    question=q.question[0];expected=dns.name.from_text(challenge(zone,nonce));apex=dns.name.from_text(zone)
    if question.rdclass!=1 or question.rdtype not in (1,28,2,6):return None,None
    if question.name!=expected and not (ns and question.name==apex):return None,None
    r=dns.message.make_response(q);r.flags=(r.flags|dns.flags.AA)&~dns.flags.RA
    soa=None
    if ns:
        ns=dns.name.from_text(ns).to_text()
        soa=dns.rrset.from_text(apex,0,'IN','SOA',f'{ns} hostmaster.{apex.to_text()} 1 60 60 60 0')
        if question.name==apex and question.rdtype==2:r.answer.append(dns.rrset.from_text(apex,60,'IN','NS',ns))
        elif question.name==apex and question.rdtype==6:r.answer.append(soa)
    if question.name==expected and question.rdtype==1:r.answer.append(dns.rrset.from_text(expected,0,'IN','A','192.0.2.1'))
    if not r.answer and soa:r.authority.append(soa)
    # Никакого подключения к возвращённому адресу; он зарезервирован для документации.
    record={'Name':expected.to_text(),'ResolverIP':str(ipaddress.ip_address(peer[0])),'Type':dns.rdatatype.to_text(question.rdtype)} if question.name==expected and question.rdtype in (1,28) else None
    return r.to_wire(),record


def observe(zone,nonce,listen='127.0.0.1',port=5353,seconds=60,ready=lambda name:None,ns=None,stop=None):
    name=challenge(zone,nonce);address=ipaddress.ip_address(listen)
    if not 1<=port<=65535 or not 1<=seconds<=180:raise ValueError('Порт 1–65535, окно 1–180 секунд')
    if ns:
        ns_name=dns.name.from_text(ns)
        if ns_name.is_subdomain(dns.name.from_text(zone)):raise ValueError('Укажите внешнее для тестовой зоны имя NS с существующей адресной записью')
    if not address.is_loopback and not ns:raise ValueError('Внешний bind требует явно заданный NS собственной тестовой зоны')
    from cancellation import current
    if stop is None:stop=current.get()
    note='Источник запроса на наблюдателе не обязательно совпадает с настроенным DNS или первым звеном цепочки.'
    if stop is not None and stop.is_set():return {'Name':name,'Observations':[],'Cancelled':True,'Note':note}
    rows=[];received=0;deadline=time.monotonic()+seconds
    with socket.socket(socket.AF_INET6 if address.version==6 else socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((str(address),port));ready(name)
        while received<300 and len(rows)<100 and time.monotonic()<deadline and not (stop is not None and stop.is_set()):
            sock.settimeout(max(.001,min(.5,deadline-time.monotonic())))
            try:wire,peer=sock.recvfrom(4096)
            except socket.timeout:continue
            if (stop is not None and stop.is_set()) or time.monotonic()>=deadline:break
            received+=1;response,record=reply(wire,zone,nonce,peer,ns)
            if response is not None:
                # Ответ ограничен размером обычного DNS; нет обработки посторонних имён.
                sock.sendto(response,peer)
                if record is not None:rows.append(record)
    return {'Name':name,'Observations':rows,'Cancelled':bool(stop is not None and stop.is_set()),'Note':note}


def probe(zone,nonce):
    name=challenge(zone,nonce)
    try:answers=socket.getaddrinfo(name,None,socket.AF_INET,socket.SOCK_STREAM);status='RESOLVED' if answers else 'NO_ANSWER'
    except OSError:status='NO_ANSWER'
    return {'Name':name,'Status':status,'Note':'Для вывода нужны наблюдения авторитетного сервера. Один запрос не доказывает отсутствие утечки.'}


def assess(zone,nonce,observations,allowed):
    name=challenge(zone,nonce)
    if not isinstance(observations,list) or len(observations)>1000 or not isinstance(allowed,(list,tuple)) or len(allowed)>256:raise ValueError('Лимит наблюдений или ожидаемых сетей')
    nets=[ipaddress.ip_network(x,strict=False) for x in allowed]
    seen=set()
    for r in observations:
        if not isinstance(r,dict) or not isinstance(r.get('Name'),str):raise ValueError('Некорректное DNS-наблюдение')
        if r['Name'].rstrip('.').casefold()!=name.rstrip('.').casefold():continue
        if r.get('Type','A') not in ('A','AAAA') or not isinstance(r.get('ResolverIP'),str):raise ValueError('Некорректный источник контрольного запроса')
        address=ipaddress.ip_address(r['ResolverIP'])
        if getattr(address,'scope_id',None):raise ValueError('IP с зоной интерфейса не поддерживается')
        seen.add(str(address))
    ips=sorted(seen)
    outside=[x for x in ips if not any(ipaddress.ip_address(x) in net for net in nets)] if nets else []
    return {'Name':name,'Observed':ips,'OutsideExpected':outside,'Status':'INCONCLUSIVE' if not ips or not nets else 'UNEXPECTED_SOURCE' if outside else 'EXPECTED_SOURCES_ONLY','Note':'Сопоставление видимых источников рекурсивных запросов; не доказывает прохождение через VPN или отсутствие других утечек.'}
