"""Импорт только контрольных DNS-запросов из журнала собственного BIND 9."""
import ipaddress
import re
from pathlib import Path
from leak_lab import challenge,assess

LINE=re.compile(r'\bclient (?:@0x[0-9a-fA-F]+ )?(?P<ip>[0-9a-fA-F:.]+)#(?P<port>\d{1,5}) \([^\r\n()]+\):\s*query:\s*(?P<name>\S+)\s+IN\s+(?P<type>A|AAAA)(?:\s|$)',re.ASCII)


def read(path,zone,nonce,allowed=()):
    name=challenge(zone,nonce); rows=set();count=0
    with Path(path).open('rb') as f:
        while True:
            raw=f.readline(16385)
            if not raw:break
            count+=len(raw)
            if count>16_000_000 or len(raw)>16384:raise ValueError('Журнал превышает лимит 16 МБ или длину строки 16 КБ')
            match=LINE.search(raw.decode('utf-8',errors='replace'))
            if not match or match['name'].rstrip('.').lower()!=name.rstrip('.').lower():continue
            try:
                ip=str(ipaddress.ip_address(match['ip']))
                if not 1<=int(match['port'])<=65535:continue
            except ValueError:continue
            rows.add((ip,match['type']))
            if len(rows)>1000:raise ValueError('Слишком много контрольных источников')
    observations=[{'Name':name,'ResolverIP':ip,'Type':kind} for ip,kind in sorted(rows)]
    return {'Name':name,'Observations':observations,'Assessment':assess(zone,nonce,observations,allowed),'Note':'Локальный импорт журнала BIND собственной тестовой зоны; остальные имена не экспортируются.'}
