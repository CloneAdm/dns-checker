"""Импорт отчётов Router Lite без выдуманных TTL или задержек DNS."""
import ipaddress
import re
from pathlib import Path


def read(path,domain,engine):
    from cancellation import checkpoint
    checkpoint()
    from tools_cli import domains
    names=domains([domain],engine)
    if len(names)!=1:raise ValueError('Укажите один фактический домен отчёта')
    from release_verify import read_bounded_file
    raw=read_bounded_file(Path(path),1_000_000,'TSV слишком большой')
    lines=raw.decode('utf-8-sig').splitlines()
    if not lines or lines[0]!='Group\tDNS\tProvider\tType\tStatus\tIPs':raise ValueError('Неизвестный формат Router Lite')
    rows=[]; seen=set(); ips=set(); ping=[]; ping_seen=set(); in_ping=False
    def wire_ip(value):
        checkpoint()
        if '%' in value:raise ValueError('Область IPv6 недопустима в отчёте роутера')
        return str(ipaddress.ip_address(value))
    for line in lines[1:]:
        checkpoint()
        if not line:continue
        if line=='IP\tPing\tLoss':
            if in_ping:raise ValueError('Повтор раздела ICMP')
            in_ping=True;continue
        parts=line.split('\t')
        if in_ping:
            if len(parts)!=3:raise ValueError('Некорректная строка ICMP')
            address=wire_ip(parts[0]);status=parts[1];loss=parts[2]
            if status not in ('OK','PARTIAL','FAIL','ERROR'):raise ValueError('Неизвестный статус ICMP')
            if loss!='-' and not re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,6})?%',loss):raise ValueError('Некорректный формат потерь ICMP')
            percent=None if loss=='-' else float(loss[:-1])
            if percent is not None and not 0<=percent<=100:raise ValueError('Некорректная доля потерь')
            if address not in ips or address in ping_seen:raise ValueError('ICMP для неизвестного или повторного IP')
            ping_seen.add(address)
            ping.append({'IP':address,'Ping':status,'Loss_pct':percent,'RTT_ms':None});continue
        if len(parts)!=6:raise ValueError('Некорректная строка DNS')
        group,resolver,provider,kind,status,raw=parts
        if not group or not provider or not group.isprintable() or not provider.isprintable():raise ValueError('Недопустимый текст DNS')
        if resolver!='SYSTEM':resolver=wire_ip(resolver)
        if kind not in ('A','AAAA') or status not in ('OK','TIMEOUT','NXDOMAIN','SERVFAIL','REFUSED','NO_RECORDS','ERROR'):raise ValueError('Некорректный тип или статус')
        key=(resolver,kind)
        if key in seen:raise ValueError('Повтор DNS в отчёте')
        seen.add(key)
        if raw!='-' and raw.count(',')>=4096:raise ValueError('Слишком много IP в DNS-строке')
        addresses=[wire_ip(a) for a in raw.split(',')] if raw!='-' else []
        if any(ipaddress.ip_address(a).version!=(4 if kind=='A' else 6) for a in addresses) or bool(addresses)!=(status=='OK'):raise ValueError('IP не соответствует типу или статусу')
        if len(addresses)!=len(set(addresses)):raise ValueError('Повтор IP в DNS-строке')
        ips.update(addresses)
        if len(ips)>100000:raise ValueError('Слишком много уникальных IP')
        rows.append({'Group':group[:64],'DNS':resolver,'Provider':provider[:128],'Type':kind,'Status':status,'Records':dict.fromkeys(addresses,None),'Transport':'RouterLite','ActualTransport':'UNKNOWN','DNS_ms':None,'ResolverPort':53,'Error':'','CNAME':[],'AD':None,'Attempts':None})
        if len(rows)>400:raise ValueError('Слишком много строк')
    if not rows:raise ValueError('Нет DNS-строк')
    ping_by_ip={r['IP']:r for r in ping}
    unique=[ping_by_ip.get(address,{'IP':address,'Ping':'SKIP','Loss_pct':None,'RTT_ms':None}) for address in sorted(ips)]
    checkpoint()
    return {'Summary':{'Domain':names[0],'Queries':len(rows),'Successful':sum(r['Status']=='OK' for r in rows),'UniqueIPs':len(ips),'Version':'RouterLite','Source':'manual-import'},'Queries':rows,'UniqueIPs':unique,'Note':'Домен указан оператором; исходный TSV не содержит его. Время получения — время импорта; TTL, RTT DNS и транспорт неизвестны.'}
