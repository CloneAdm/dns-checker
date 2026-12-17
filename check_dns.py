#!/usr/bin/env python3
"""Кроссплатформенная диагностика DNS, DDNS и сетевой доступности."""
import argparse
import contextvars
import base64
import collections
import concurrent.futures as futures
import csv
import datetime as dt
import html
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit
import advanced
import cancellation
import answer_groups
import console_ui
import suite
import network_tools

ROOT = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
VERSION = '45.19.0'
GROUPS = ('All', 'RU', 'Global', 'ISP', 'System', 'Custom')
TRANSPORTS = ('Auto', 'UDP', 'TCP', 'DoH', 'DoT', 'All')
TYPES = ('A', 'AAAA', 'Both')
DEFAULTS = dict(DnsTimeoutSeconds=3, DnsTries=1, Workers=8, Transport='Auto', Ports=[], ConnectTimeoutMs=1500, History=True, Html=True, Color=True, Dnssec=False, ExpectedIPs=[], ExitOnMismatch=False, Port=53, Authoritative=False, AuthorityResolver="1.1.1.1", AuthorityTransport="DoH", AuthorityMaxLabels=12, AuthorityMaxNS=8, AuthorityMaxIPsPerNS=2, AuthorityBudgetSeconds=45, AuthorityPort=53, AuthorityAllowPrivate=False, Interception=False, Watch=False, WatchIntervalSeconds=60, WatchRounds=0, ExitOnChange=False, TLSCAFile=None)
COLORS = {'OK':'32','PARTIAL':'33','SKIP':'90','NO_RECORDS':'33','NXDOMAIN':'33','UNSUPPORTED':'90','DIFFERENT':'33','CHANGED':'33','SAME':'32','MATCH':'32'}
COLOR = True
_QUIET = contextvars.ContextVar("quiet", default=False)

def paint(text, status):
    return f'\033[{COLORS.get(status,"31")}m{text}\033[0m' if COLOR and not _QUIET.get() and sys.stdout.isatty() and 'NO_COLOR' not in os.environ else text

def section(title):
    print('\n'+'='*76+'\n  '+title+'\n'+'='*76, flush=True)

def progress(i,n):
    filled=20*i//max(n,1)
    return f"[{'#'*filled}{'.'*(20-filled)}] {i:3}/{n:<3}"

def ip(value):
    return str(ipaddress.ip_address(value))

def split(items):
    if isinstance(items,str): items=[items]
    return [part.strip() for entry in items for part in str(entry).split(',') if part.strip()]

def parse_args(argv=None):
    p=argparse.ArgumentParser(description=__doc__, epilog='Приоритет: CLI, config.local.json, config.json. --config выбирает другой файл переопределений. Отчёты сохраняются относительно проекта.')
    p.add_argument('hostname',nargs='?'); p.add_argument('--version',action='version',version=VERSION)
    p.add_argument('--config',type=Path); p.add_argument('--domain'); p.add_argument('--group',choices=GROUPS); p.add_argument('--type',choices=TYPES)
    p.add_argument('--transport',choices=TRANSPORTS); p.add_argument('--server',action='append',help='IP DNS через запятую; можно повторять')
    for flag in ('count','timeout-ms','dns-timeout','dns-tries','workers','connect-timeout-ms'):
        p.add_argument('--'+flag,type=int)
    p.add_argument('--ports',action='append',help='TCP-порты для проверки полученных IP, например 443,80; только по запросу')
    p.add_argument('--expected-ip',action='append',help='Ожидаемые IP через запятую, отдельно для каждого семейства')
    p.add_argument('--output-dir'); p.add_argument('--list',action='store_true')
    p.add_argument('--dns64',action='store_true',help='Отдельный тест DNS64 по ipv4only.arpa')
    p.add_argument('--system-dns-audit',action='store_true',help='Список системных DNS и сравнение с ожидаемыми')
    p.add_argument('--expected-system-dns',action='append',help='Ожидаемые системные DNS, IP через запятую')
    p.add_argument('--authority-resolver',help='IP начального резолвера или SYSTEM'); p.add_argument('--authority-transport',choices=TRANSPORTS[:-1],help='Транспорт поиска NS'); p.add_argument('--authority-budget',type=int,help='Общий лимит поиска и опроса NS, секунды')
    p.add_argument('--tls-ca-file',help='Файл доверенных CA; проверка сертификатов остаётся включённой'); p.add_argument('--full',action='store_true',help='Все транспорты, авторитетные NS и аномалии DNS'); p.add_argument('--watch-interval',type=int,help='Интервал мониторинга, секунды'); p.add_argument('--watch-rounds',type=int,help='0 = до остановки'); p.add_argument('--tui',action='store_true',help='Интерактивное меню'); p.add_argument('--run',action='store_true',help='Запуск без меню')
    for flag in ('tcp-only','no-ping','no-save','no-history','no-html','no-color','dnssec','exit-on-mismatch','authoritative','interception','watch','exit-on-change'):
        p.add_argument('--'+flag,action='store_true',default=None,help={'authoritative':'Найти NS зоны и опросить без рекурсии','interception':'Проверить .invalid и сравнить обычный и защищённый DNS','watch':'Повторять проверки в текущем процессе','exit-on-change':'Код 4 при обнаружении изменений'}.get(flag))
    p.add_argument('--plain-tui',action='store_true',help='Построчное меню без полноэкранного режима (Windows / SSH)')
    import lab_cli
    lab_cli.add_args(p)
    suite.add_args(p)
    p._positionals.title='Позиционные параметры'; p._optionals.title='Параметры'
    a=p.parse_args(argv)
    try:
        from strict_json import read_file
        base=read_file(ROOT/'config.json',2_000_000)
        if not isinstance(base,dict):raise ValueError('config.json должен содержать объект')
        cfg={**DEFAULTS,**suite.DEFAULTS,**base}
        overlay=a.config or ROOT/'config.local.json'
        if a.config or overlay.exists():
            local=read_file(overlay,2_000_000)
            if not isinstance(local,dict):raise ValueError('Локальный конфиг должен содержать объект')
            cfg.update(local)
        keys={'domain':'Domain','group':'Group','type':'Type','transport':'Transport','server':'Server','count':'Count','timeout_ms':'TimeoutMs','dns_timeout':'DnsTimeoutSeconds','dns_tries':'DnsTries','workers':'Workers','connect_timeout_ms':'ConnectTimeoutMs','ports':'Ports','expected_ip':'ExpectedIPs','output_dir':'OutputDir','tcp_only':'TcpOnly','no_ping':'NoPing','no_save':'NoSave','dnssec':'Dnssec','exit_on_mismatch':'ExitOnMismatch','authoritative':'Authoritative','interception':'Interception','authority_resolver':'AuthorityResolver','authority_transport':'AuthorityTransport','authority_budget':'AuthorityBudgetSeconds','watch':'Watch','watch_interval':'WatchIntervalSeconds','watch_rounds':'WatchRounds','exit_on_change':'ExitOnChange','tls_ca_file':'TLSCAFile'}
        for arg,key in keys.items():
            val=getattr(a,arg)
            if val is not None: cfg[key]=val
        for arg,key in [('no_history','History'),('no_html','Html'),('no_color','Color')]:
            if getattr(a,arg): cfg[key]=False
        if a.hostname and a.domain: raise ValueError('use positional hostname or --domain, not both')
        if a.hostname: cfg['Domain']=a.hostname
        if a.full:
            if a.tcp_only or (a.transport and a.transport!='All'): raise ValueError('--full conflicts with explicit non-All transport')
            cfg.update(Transport='All',TcpOnly=False,Authoritative=True,Interception=True)
        if cfg['TLSCAFile'] is not None:
            if not isinstance(cfg['TLSCAFile'],str) or not Path(cfg['TLSCAFile']).is_file(): raise ValueError('TLSCAFile must point to a readable CA bundle')
            cfg['TLSCAFile']=str(Path(cfg['TLSCAFile']).resolve())
        if a.transport and a.tcp_only: raise ValueError('--tcp-only conflicts with --transport')
        if a.transport: cfg['TcpOnly']=False
        if cfg['TcpOnly']: cfg['Transport']='TCP'
        if cfg['Group'] not in GROUPS or cfg['Type'] not in TYPES or cfg['Transport'] not in TRANSPORTS: raise ValueError('invalid Group, Type or Transport')
        for key,lo,hi in [('Count',1,20),('TimeoutMs',100,15000),('DnsTimeoutSeconds',1,30),('DnsTries',1,5),('Workers',1,32),('ConnectTimeoutMs',100,15000),('Port',1,65535),('AuthorityPort',1,65535),('AuthorityMaxLabels',1,128),('AuthorityMaxNS',1,20),('AuthorityMaxIPsPerNS',1,8),('AuthorityBudgetSeconds',1,600),('WatchIntervalSeconds',5,86400),('WatchRounds',0,100000)]:
            if type(cfg[key]) is not int or not lo<=cfg[key]<=hi: raise ValueError(f'{key}: integer {lo}..{hi} required')
        for key in ('TcpOnly','NoPing','NoSave','History','Html','Color','Dnssec','ExitOnMismatch','Authoritative','AuthorityAllowPrivate','Interception','Watch','ExitOnChange'):
            if type(cfg[key]) is not bool: raise ValueError(f'{key}: boolean required')
        domain=cfg['Domain'].strip().rstrip('.').encode('idna').decode('ascii').lower()
        if len(domain)>253 or not all(re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?',x) for x in domain.split('.')): raise ValueError('invalid hostname; use a domain, not URL')
        cfg['Domain']=domain
        if not isinstance(cfg['OutputDir'],str) or not cfg['OutputDir'].strip(): raise ValueError('invalid OutputDir')
        cfg['Ports']=list(dict.fromkeys(int(x) for x in split(cfg['Ports'])))
        if any(not 1<=x<=65535 for x in cfg['Ports']) or len(cfg['Ports'])>20: raise ValueError('maximum 20 TCP ports, range 1..65535')
        cfg['ExpectedIPs']=sorted(set(ip(x) for x in split(cfg['ExpectedIPs'])))
        cfg['Server']=list(dict.fromkeys(ip(x) for x in split(cfg['Server'])))
        cfg['AuthorityResolver']=ip(cfg['AuthorityResolver']) if cfg['AuthorityResolver']!='SYSTEM' else 'SYSTEM'
        if cfg['AuthorityTransport'] not in TRANSPORTS[:-1]: raise ValueError('invalid AuthorityTransport')
        if cfg['Authoritative'] and cfg['AuthorityTransport'] in ('DoH','DoT') and not any(r['DNS']==cfg['AuthorityResolver'] and r.get(cfg['AuthorityTransport']) for r in cfg['Resolvers']): raise ValueError('AuthorityResolver must have the chosen secure endpoint in Resolvers; or use Auto')
        lab_cli.apply(cfg,a)
        cfg['DNS64Only']=a.dns64; cfg['SystemDNSAuditOnly']=a.system_dns_audit
        cfg['ExpectedSystemDNS']=list(dict.fromkeys(ip(x) for x in split(a.expected_system_dns if a.expected_system_dns is not None else cfg.get('ExpectedSystemDNS',[]))))
        explicit_ui=a.tui or a.plain_tui or a.textual or a.legacy_tui
        cfg['TUI']=bool(explicit_ui or (not a.run and not (sys.argv[1:] if argv is None else argv) and advanced.sys_tty()))
        cfg['PlainTUI']=a.plain_tui
        if explicit_ui and a.run: raise ValueError('Режим меню несовместим с --run')
        if sum(bool(x) for x in (a.plain_tui,a.textual,a.legacy_tui))>1: raise ValueError('Выберите только один интерфейс')
        suite.apply(cfg,a)
        # Явно выбранный CLI-интерфейс имеет приоритет над старым локальным конфигом.
        if a.textual: cfg['LegacyTUI']=False
        if a.legacy_tui: cfg['Textual']=False
        cfg['Database']=str(ROOT/Path(cfg['Database']))
        chosen=select_resolvers(cfg)
        if not chosen and not cfg['TUI'] and not cfg['ListInterfaces'] and not (a.dns64 or a.system_dns_audit or cfg.get('LabAction')): raise ValueError('no resolvers selected')
        return cfg,chosen,a.list
    except (OSError,ValueError,TypeError,KeyError,AttributeError,UnicodeError) as e: p.error(str(e))

def select_resolvers(cfg):
        chosen=[]; seen=set()
        for entry in cfg['Resolvers']:
            r=dict(entry)
            if not isinstance(r['Name'],str) or not r['Name'].strip() or r['Group'] not in GROUPS[1:]: raise ValueError('invalid resolver entry')
            if r['DNS']!='SYSTEM': r['DNS']=ip(r['DNS'])
            for key in ('Port','DoTPort'):
                if key in r and (type(r[key]) is not int or not 1<=r[key]<=65535): raise ValueError(f'invalid {key}')
            if r.get('DoH'):
                u=urlsplit(r['DoH'])
                if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment: raise ValueError('DoH requires an HTTPS URL without credentials or fragment')
            if r.get('DoT') and (not isinstance(r['DoT'],str) or '/' in r['DoT']): raise ValueError('invalid DoT hostname')
            ident=(r['DNS'],r.get('Port',cfg['Port']),r.get('DoH'),r.get('DoT'),r.get('DoTPort',853))
            if type(r.get('Enabled',True)) is not bool: raise ValueError('Enabled: true или false')
            if r.get('Enabled',True) and (cfg['Group']=='All' or cfg['Group']==r['Group']) and ident not in seen: chosen.append(r); seen.add(ident)
        for raw in split(cfg['Server']):
            address=ip(raw)
            if not any(r['DNS']==address for r in chosen):
                # Используем известные защищённые адреса и при ручном выборе DNS.
                known=next((r for r in cfg['Resolvers'] if r['DNS']==address),None)
                chosen.append({**(known or dict(Name='Custom '+address,DNS=address)), 'Group':'Custom'})
        return chosen

def load_dns():
    import dns.message, dns.query, dns.resolver, dns.rcode, dns.flags, dns.rdatatype, dns.exception
    return dns

def jobs_for(cfg,servers):
    kinds=('A','AAAA') if cfg['Type']=='Both' else (cfg['Type'],)
    for r in servers:
        transports=('UDP','TCP','DoH','DoT') if cfg['Transport']=='All' else (cfg['Transport'],)
        for kind in kinds:
            for transport in transports:
                if cfg['Transport']=='All' and transport in ('DoH','DoT') and not r.get(transport): continue
                yield r,kind,transport

def extract_response(dns, response, kind, domain):
    code=dns.rcode.to_text(response.rcode()); records={}; aliases=[]
    if response.flags & dns.flags.TC: return 'TRUNCATED',{},[]
    if code!='NOERROR': return code,{},[]
    # Только IN, запрошенное имя и однозначная цепочка CNAME.
    name=dns.name.from_text(domain.rstrip('.')+'.'); visited=set()
    wanted=dns.rdatatype.from_text(kind)
    while True:
        if name in visited or len(visited)>=32: return 'ERROR',{},aliases
        visited.add(name)
        rows=[rr for rr in response.answer if rr.name==name and rr.rdclass==dns.rdataclass.IN]
        matches=[rr for rr in rows if rr.rdtype==wanted]
        cnames=[rr for rr in rows if rr.rdtype==dns.rdatatype.CNAME]
        if len(matches)>1 or len(cnames)>1 or any(len(rr)!=1 for rr in cnames): return 'ERROR',{},aliases
        if kind!='CNAME' and matches and cnames: return 'ERROR',{},aliases
        if matches:
            rr=matches[0]
            for item in rr: records[ip(item.address) if kind in ('A','AAAA') else item.to_text()]=rr.ttl
            break
        if kind=='CNAME' or not cnames: break
        name=cnames[0][0].target; aliases.append(name.to_text())
    return ('OK' if records else 'NO_RECORDS'),records,aliases

def exchange(dns,q,r,transport,timeout,cfg):
    cancellation.checkpoint()
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0:
        raise ValueError('DNS timeout must be finite and positive')
    deadline=time.monotonic()+timeout

    def remaining():
        cancellation.checkpoint()
        left=deadline-time.monotonic()
        if left<=0:raise TimeoutError('DNS deadline exceeded')
        return left

    addresses=[r['DNS']]
    if r['DNS']=='SYSTEM':
        addresses=[str(x) for x in dns.resolver.Resolver().nameservers]
        remaining()
        if not addresses:raise ValueError('no configured system DNS servers')
    last=None
    for address in addresses:
        remaining()
        try:
            port=r.get('Port',cfg['Port'])
            binding={'source':network_tools.source_for(cfg['Interface'],ipaddress.ip_address(address).version)} if cfg.get('Interface') else {}
            if transport=='Auto':
                response,fallback=dns.query.udp_with_fallback(q,address,timeout=remaining(),port=port,**binding)
                remaining()
                return response,address,'TCP' if fallback else 'UDP'
            if transport=='UDP':response=dns.query.udp(q,address,timeout=remaining(),port=port,**binding)
            elif transport=='TCP':response=dns.query.tcp(q,address,timeout=remaining(),port=port,**binding)
            elif transport=='DoT':response=dns.query.tls(q,address,timeout=remaining(),port=r.get('DoTPort',853),server_hostname=r['DoT'],verify=cfg.get('TLSCAFile') or True,**binding)
            elif transport=='DoH':
                if not dns.query.have_doh:raise ValueError('DoH HTTP/1.1/2 недоступен; автоматический переход на HTTP/3 запрещён')
                verify=ssl.create_default_context(cafile=cfg['TLSCAFile']) if cfg.get('TLSCAFile') else True
                response=dns.query.https(q,r['DoH'],timeout=remaining(),port=urlsplit(r['DoH']).port or 443,bootstrap_address=address,verify=verify,**binding)
            else:raise ValueError('Неизвестный DNS-транспорт')
            remaining()
            return response,address,transport
        except cancellation.Cancelled:raise
        except Exception as e:last=e
    remaining()
    if last:raise last
    raise TimeoutError('DNS deadline exceeded')

def query(cfg,r,kind,transport):
    dns=load_dns(); start=time.perf_counter(); records={}; aliases=[]; actual=transport; endpoint=r['DNS']; error=''; ad=None; attempts=0
    if transport in ('DoH','DoT') and (not r.get(transport) or r['DNS']=='SYSTEM'):
        status='UNSUPPORTED'
    else:
        q=dns.message.make_query(cfg['Domain']+'.',kind,want_dnssec=cfg['Dnssec']); status='ERROR'
        for attempts in range(1,cfg['DnsTries']+1):
            cancellation.checkpoint()
            try:
                response,endpoint,actual=exchange(dns,q,r,transport,cfg['DnsTimeoutSeconds'],cfg)
                cancellation.checkpoint()
                if not q.is_response(response): raise ValueError('DNS response does not match query')
                status,records,aliases=extract_response(dns,response,kind,cfg['Domain']); ad=bool(response.flags & dns.flags.AD); error=''; break
            except cancellation.Cancelled:raise
            except (dns.exception.Timeout,TimeoutError,socket.timeout) as e: status='TIMEOUT'; error=str(e)
            except Exception as e:
                status='ERROR'; error=f'{type(e).__name__}: {e}'[:500]
    return dict(Group=r['Group'],Provider=r['Name'],DNS=r['DNS'],ResolverPort=r.get('Port',cfg['Port']),Endpoint=endpoint,Type=kind,Transport=transport,ActualTransport=actual,Status=status,DNS_ms=round((time.perf_counter()-start)*1000,3),Records=records,CNAME=aliases,AD=ad,Attempts=attempts,Error=error)

def ping_ip(cfg,address):
    if cfg.get('Interface'): return dict(Ping='UNSUPPORTED',Received=0,Sent=0,RTT_ms=None,Loss_pct=None,PingDetail='ICMP с привязкой не поддерживается')
    n=cfg['Count']; timeout=cfg['TimeoutMs']/1000; durations=[]; details=[]
    if os.name!='nt' and not shutil.which('ping'): return dict(Ping='UNAVAILABLE',Received=0,Sent=0,RTT_ms=None,Loss_pct=None,PingDetail='ping executable not found')
    if os.name=='nt':
        # NET Ping исключает разбор локализованного вывода Windows (включая IPv6).
        script = r"""$ErrorActionPreference='Stop'; $p=New-Object System.Net.NetworkInformation.Ping; $out=@(); try { for($i=0;$i -lt [int]$env:DC_COUNT;$i++){ try { $r=$p.Send($env:DC_IP,[int]$env:DC_TIMEOUT); $out+=@{Status=$r.Status.ToString(); RTT=$r.RoundtripTime} } catch { $out+=@{Status='Error'; RTT=0} } } } finally { $p.Dispose() }; ConvertTo-Json -InputObject @($out) -Compress"""
        try:
            exe=shutil.which('powershell.exe') or shutil.which('pwsh.exe')
            if not exe: raise OSError('PowerShell not found')
            proc=subprocess.run([exe,'-NoProfile','-NonInteractive','-EncodedCommand',base64.b64encode(script.encode('utf-16-le')).decode('ascii')],capture_output=True,timeout=n*timeout+15,env={**os.environ,'DC_COUNT':str(n),'DC_IP':address,'DC_TIMEOUT':str(cfg['TimeoutMs'])},check=True)
            replies=json.loads(proc.stdout.decode('utf-8-sig'))
            durations=[r['RTT'] for r in replies if r['Status']=='Success']; received=len(durations)
            status='OK' if received==n else 'PARTIAL' if received else 'ERROR' if any(r['Status']=='Error' for r in replies) else 'FAIL'
            return dict(Ping=status,Received=received,Sent=len(replies),RTT_ms=round(sum(durations)/received,1) if received else None,Loss_pct=round(100*(n-received)/n,1) if status!='ERROR' else None,PingDetail=', '.join(r['Status'] for r in replies))
        except (OSError,ValueError,subprocess.SubprocessError) as e:
            return dict(Ping='ERROR',Received=0,Sent=0,RTT_ms=None,Loss_pct=None,PingDetail=str(e))
    # Различия iputils и BSD ping: в macOS IPv6 использует отдельную команду.
    for _ in range(n):
        cancellation.checkpoint()
        if sys.platform=='darwin':
            args=['ping6','-n','-c','1',address] if ':' in address else ['ping','-n','-c','1','-W',str(cfg['TimeoutMs']),address]
        else: args=['ping','-n','-c','1','-W',str(timeout),'-6' if ':' in address else '-4',address]
        try:
            proc=subprocess.run(args,capture_output=True,timeout=timeout+3,env={**os.environ,'LC_ALL':'C'})
            out=proc.stdout.decode(errors='replace')+'\n'+proc.stderr.decode(errors='replace')
            # Разбираем ответ echo, а не ошибку ICMP.
            match=re.search(r'(?:time|время)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс)',out,re.I)
            if proc.returncode==0 and match:
                durations.append(float(match[2].replace(',','.')) if match and match[1]=='=' else (0.5 if match else None))
            elif proc.returncode not in (0,1): details.append(out.strip()[-250:] or f'exit {proc.returncode}')
        except subprocess.TimeoutExpired: continue
        except OSError as e: details.append(str(e)); break
    received=len(durations); valid=[x for x in durations if x is not None]
    status='OK' if received==n else 'PARTIAL' if received else 'ERROR' if details else 'FAIL'
    return dict(Ping=status,Received=received,Sent=n,RTT_ms=round(sum(valid)/len(valid),1) if valid else None,Loss_pct=round(100*(n-received)/n,1) if status!='ERROR' else None,PingDetail='; '.join(details)[:500])

def tcp_check(cfg,address,port):
    start=time.monotonic()
    try:
        source=network_tools.source_for(cfg['Interface'],ipaddress.ip_address(address).version) if cfg.get('Interface') else None
        with socket.create_connection((address,port),timeout=cfg['ConnectTimeoutMs']/1000,source_address=(source,0) if source else None): pass
        status='OPEN'; error=''
    except ConnectionRefusedError: status='REFUSED'; error='connection refused'
    except TimeoutError: status='TIMEOUT'; error='connection timed out'
    except (OSError,ValueError) as e: status='ERROR'; error=str(e)
    return dict(IP=address,Port=port,Status=status,Connect_ms=round((time.monotonic()-start)*1000,1),Error=error)

def parallel(jobs,worker,workers,display):
    results=[None]*len(jobs)
    cancellation.checkpoint()
    stop=cancellation.current.get()
    # Не создаём очередь на тысячи запросов: одновременно выполняется не больше Workers.
    with console_ui.live(len(jobs),COLOR and not _QUIET.get()) as advance, futures.ThreadPoolExecutor(max_workers=workers) as pool:
        remaining=iter(enumerate(jobs)); pending={}; count=0
        def submit_one():
            cancellation.checkpoint()
            item=next(remaining,None)
            if item is not None:
                i,job=item; pending[pool.submit(contextvars.copy_context().run,worker,*job)]=i
        try:
            for _ in range(min(workers,len(jobs))):submit_one()
            while pending:
                cancellation.checkpoint()
                done,_=futures.wait(pending,timeout=.1 if stop is not None else None,return_when=futures.FIRST_COMPLETED)
                for f in done:
                    idx=pending.pop(f); results[idx]=f.result(); count+=1
                    display(count,len(jobs),results[idx]); advance()
                    submit_one()
            cancellation.checkpoint()
        finally:
            for f in pending:f.cancel()
    return results

def key(q): return (q['DNS'],q['Type'],q.get('Transport','Auto'),q.get('ResolverPort',53))

def signature(q): return (q['Status'],tuple(sorted(q.get('Records',{}))))

def compare_transports(queries):
    from answer_groups import canonical_signature,resolver_identity,text_transport,DETERMINATE,WIRE_TRANSPORTS
    cancellation.checkpoint()
    def observed(row):
        value=row.get('ActualTransport')
        if value is None or value=='':return None
        if not isinstance(value,str) or value not in WIRE_TRANSPORTS:raise ValueError('Unknown actual transport')
        return value
    grouped=collections.defaultdict(lambda:collections.defaultdict(list))
    for q in queries:
        cancellation.checkpoint()
        try:
            address,port=resolver_identity(q);transport=text_transport(q.get('Transport'))
            kind=q['Type']
            if kind not in ('A','AAAA'):continue
        except (ValueError,TypeError,KeyError,AttributeError):continue
        grouped[(address,kind,port)][transport].append(q)
    result=[]
    for (address,kind,port),g in sorted(grouped.items()):
        for left,right in [('UDP','DoH'),('UDP','DoT'),('TCP','DoH'),('TCP','DoT'),('Auto','DoH'),('Auto','DoT'),('DoH','DoT')]:
            cancellation.checkpoint()
            if left not in g or right not in g:continue
            a,b=g[left],g[right];state='INCONCLUSIVE';reason='';sa=sb=None
            actual_left=actual_right=None
            if len(a)!=1 or len(b)!=1:reason='AMBIGUOUS_ROWS'
            else:
                a,b=a[0],b[0]
                try:
                    sa=canonical_signature(a);sb=canonical_signature(b)
                    if sa[0] not in DETERMINATE or sb[0] not in DETERMINATE:reason='UNKNOWN_ANSWER'
                    else:
                        try:actual_left,actual_right=observed(a),observed(b)
                        except ValueError:reason='UNKNOWN_ACTUAL_TRANSPORT'
                        else:
                            if actual_left and actual_right and actual_left==actual_right:reason='SAME_ACTUAL_TRANSPORT'
                            elif address=='SYSTEM' or address.startswith('provider:'):reason='UNKNOWN_RESOLVER'
                            elif (actual_left is None)!=(actual_right is None):reason='MIXED_TRANSPORT_EVIDENCE'
                            elif actual_left is None and (left not in WIRE_TRANSPORTS or right not in WIRE_TRANSPORTS):reason='UNKNOWN_ACTUAL_TRANSPORT'
                            else:state='SAME' if sa==sb else 'DIFFERENT'
                except (ValueError,TypeError,KeyError):reason='INVALID_ANSWER'
            result.append(dict(DNS=address,Type=kind,Port=port,Pair=left+'/'+right,Status=state,Left=str(sa),Right=str(sb),
                               ActualLeft=actual_left,ActualRight=actual_right,LegacyContext=not(actual_left and actual_right),Reason=reason))
    cancellation.checkpoint()
    return result


def compare_history(directory,domain,queries,agent="local",profile="default",interface=""):
    from answer_groups import canonical_signature,resolver_identity,text_transport,DETERMINATE
    from cancellation import checkpoint
    from release_verify import read_bounded_file
    from strict_json import loads
    from heapq import nlargest
    checkpoint()
    def index(rows):
        result={};ambiguous=set()
        if not isinstance(rows,list):return result,ambiguous
        for q in rows:
            checkpoint()
            try:
                address,port=resolver_identity(q);k=(address,q['Type'],text_transport(q['Transport']),port)
                if k[1] not in ('A','AAAA'):continue
            except (ValueError,TypeError,KeyError,AttributeError):continue
            if k in result or k in ambiguous:
                result.pop(k,None);ambiguous.add(k);continue
            try:
                sig=canonical_signature(q)
                actual=q.get('ActualTransport','');endpoint=q.get('Endpoint','')
                if not isinstance(actual,str) or not isinstance(endpoint,str) or len(actual)>64 or len(endpoint)>2048 or (actual and not actual.isprintable()) or (endpoint and not endpoint.isprintable()):raise ValueError('Некорректный контекст')
            except (ValueError,TypeError,KeyError):
                ambiguous.add(k);continue
            result[k]=(sig,(actual,endpoint))
        return result,ambiguous
    remaining,_=index(list(queries));changes=[];compared=0
    def candidates():
        for path in directory.glob('dns-results-*.json'):
            checkpoint()
            yield path
    # Bound memory and the number of report payloads read, newest names first.
    for path in nlargest(500,candidates(),key=lambda p:p.name):
        checkpoint()
        if not remaining:break
        try:
            old=loads(read_bounded_file(path,16*1024*1024).decode('utf-8-sig'))
            if not isinstance(old,dict) or not isinstance(old.get('Summary'),dict):continue
            if old['Summary'].get('Domain')!=domain:continue
            if tuple(old['Summary'].get(k,v) for k,v in [('Agent','local'),('Profile','default'),('Interface','')])!=(agent,profile,interface):continue
            previous,ambiguous=index(old.get('Queries'))
            for k in ambiguous:
                remaining.pop(k,None)
            for k in sorted(previous.keys()&remaining.keys()):
                before,before_context=previous[k];now,now_context=remaining.pop(k);compared+=1
                if before!=now:
                    same_context=before_context==now_context
                    changes.append(dict(DNS=k[0],Type=k[1],Transport=k[2],Port=k[3],Previous=str(before),Current=str(now),Report=path.name,
                                        ContextChanged=not same_context,ConfirmedIPChange=same_context and before[0] in DETERMINATE and now[0] in DETERMINATE and before[1]!=now[1]))
        except (OSError,ValueError,TypeError,KeyError):continue
    checkpoint()
    return changes,compared


def table(rows,fields):
    values=[[str(r.get(f,'-') if r.get(f) is not None else '-') for f in fields] for r in rows]
    widths=[max([len(f)]+[len(row[i]) for row in values]) for i,f in enumerate(fields)]
    return '\n'.join('  '.join(x.ljust(w) for x,w in zip(row,widths)) for row in [list(fields),['-'*w for w in widths]]+values)

def safe_csv(v):
    if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')): return "'"+v
    return v

def write_reports(directory,report):
    directory.mkdir(parents=True,exist_ok=True)
    base=directory/('dns-results-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d-%H%M%S-%f'))
    fields=('Group','Provider','DNS','Endpoint','Type','Transport','ActualTransport','IP','TTL','Status','DNS_ms','Ping','RTT_ms','Loss_pct','AD','Expected','Error')
    sections=[('Результаты DNS',report['Results'],fields),('Уникальные IP',report['UniqueIPs'],('IP','Resolvers','Ping','RTT_ms','Loss_pct')),('Доступность TCP',report['Ports'],('IP','Port','Status','Connect_ms','Error')),('Сравнение транспортов',report['TransportComparison'],('DNS','Type','Pair','Status','Left','Right')),('Изменения истории',report['Changes'],('DNS','Type','Transport','Previous','Current','Report')),('Быстрые ответы',report['Ranking'],('Provider','DNS','Type','Transport','DNS_ms')),('Авторитетные ответы',report.get('Authority',{}).get('Results',[]),('NS','IP','Type','Status','AA','Records','CNAME','DNS_ms','Error')),('Сравнение с NS',report.get('AuthorityComparison',[]),('DNS','Type','Transport','Status','AuthorityAnswers')),('Контрольный домен',report.get('Interception',{}).get('Probes',[]),('DNS','Transport','Status','DNSStatus','Records','Error')),('Сравнение транспортов контрольной проверки',report.get('Interception',{}).get('TargetComparisons',[]),('DNS','Type','Pair','Status','Left','Right')),('Признаки аномалий',report.get('Interception',{}).get('Signals',[]),('DNS','Type','Pair','Status','Reason')),('События мониторинга',report.get('MonitorEvents',[]),('DNS','Type','Transport','Event','Previous','Current')),('Оценка диагностики',report.get('Assessment',[]),('Level','Check','Finding','Action'))]
    sections.append(('Группы DNS-ответов',report.get('AnswerAgreement',{}).get('Groups',[]),('Type','Status','IPs','Count','Resolvers','Share','Members')))
    # Публикуем JSON атомарно после остальных отчётов, чтобы история не читала неполный файл.
    json_path=base.with_suffix('.json')
    with base.with_suffix('.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore'); writer.writeheader(); writer.writerows({k:safe_csv(v) for k,v in r.items()} for r in report['Results'])
    base.with_suffix('.txt').write_text('\n'.join(f'{k}: {v}' for k,v in report['Summary'].items())+'\n\n'+'\n\n'.join(title+'\n'+table(rows,fs) for title,rows,fs in sections)+('\n\nСЕТЕВАЯ ДИАГНОСТИКА\n'+json.dumps(report['Network'],ensure_ascii=False,indent=2) if 'Network' in report else ''),encoding='utf-8')
    if report['Html']:
        esc=lambda x:html.escape(str(x),quote=True)
        parts=['<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Отчёт DNS Checker</title><style>body{font:15px system-ui;background:#101722;color:#e8edf4;margin:24px}h1,h2{color:#8edee9}section{overflow:auto;margin:24px 0}table{border-collapse:collapse;width:100%;background:#182232}th,td{text-align:left;padding:9px;border-bottom:1px solid #344255;white-space:nowrap}th{background:#25364c} .ok{color:#83e3a0} .bad{color:#ffad8e} small{color:#bac8db}.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:14px}.chart{background:#182232;padding:15px;border-radius:10px}.bar{display:grid;grid-template-columns:minmax(105px,1fr) 1fr 55px;gap:8px;align-items:center;margin:9px 0}.bar span{overflow-wrap:anywhere}meter{width:100%;height:20px;accent-color:#56c9dc}</style><h1>DNS Checker '+VERSION+'</h1><small>Автономный отчёт. Расхождения DNS и отсутствие ICMP не доказывают фильтрацию.</small><section><h2>Сводка</h2><table>']
        parts.extend(f'<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>' for k,v in report['Summary'].items()); parts.append('</table></section>'); parts.append(advanced.charts(report))
        for title,rows,fs in sections:
            parts.append('<section><h2>'+esc(title)+'</h2><table><tr>'+''.join('<th>'+esc(f)+'</th>' for f in fs)+'</tr>')
            for r in rows:
                parts.append('<tr>'+''.join('<td class="'+('ok' if r.get(f) in ('OK','OPEN','SAME','MATCH') else 'bad' if f in ('Status','Ping','Expected') else '')+'">'+esc(r.get(f,'') if r.get(f) is not None else '')+'</td>' for f in fs)+'</tr>')
            parts.append('</table></section>')
        if 'Network' in report: parts.append('<section><h2>Сетевая диагностика</h2><pre style="white-space:pre-wrap">'+esc(json.dumps(report['Network'],ensure_ascii=False,indent=2))+'</pre></section>')
        base.with_suffix('.html').write_text(''.join(parts)+'</html>',encoding='utf-8')
    tmp=base.with_suffix('.json.tmp'); tmp.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); tmp.replace(json_path)
    return base

def main(argv=None):
    global COLOR
    args=sys.argv[1:] if argv is None else argv
    if args and args[0]=='tools':
        import tools_cli
        return tools_cli.main(args[1:],sys.modules[__name__])
    if args and args[0] in ('web','history','compare','metrics','import-report'):
        import service_cli
        try: return service_cli.main(args)
        except (ValueError,OSError) as e: print(str(e),file=sys.stderr); return 2
    cfg,servers,list_only=parse_args(argv); COLOR=cfg['Color']; section('DNS CHECKER '+VERSION+' | DNS / DDNS / CONNECTIVITY')
    if cfg.get('LabAction'):
        import lab_cli
        return lab_cli.run(cfg,sys.modules[__name__])
    if cfg['DNS64Only'] or cfg['SystemDNSAuditOnly']:
        import diagnostics_lab as lab
        try:
            data={}
            if cfg['DNS64Only']: data['DNS64']=lab.dns64_check(cfg,sys.modules[__name__])
            if cfg['SystemDNSAuditOnly']: data['SystemDNS']=lab.system_dns_audit(cfg['ExpectedSystemDNS'],sys.modules[__name__])
            print(json.dumps(data,ensure_ascii=False,indent=2)); return 0
        except Exception as exc: print(f'Ошибка проверки: {exc}',file=sys.stderr); return 2
    if cfg['ListInterfaces']:
        print(json.dumps(network_tools.interfaces(),ensure_ascii=False,indent=2)); return 0
    if list_only:
        print(table(servers,('Group','Name','DNS','DoH','DoT'))); print(f'Всего: {len(servers)}'); return 0
    try:
        load_dns()
        import rich
    except ImportError: print('Установите зависимости: uv sync (или python -m pip install -r requirements.txt)',file=sys.stderr); return 2
    if cfg['TUI']:
        return launch_ui(cfg,servers)
    return run(cfg,servers)

def launch_ui(cfg,servers):
    """Явный запуск, сообщения об ошибках и доступный построчный режим."""
    if not advanced.sys_tty():
        print('Для меню нужен интерактивный терминал (Windows Terminal / PowerShell / cmd). Используйте --run для автоматизации.',file=sys.stderr,flush=True)
        return 2
    engine=sys.modules[__name__]
    if cfg.get('PlainTUI'):
        return advanced.tui(cfg,servers,run,engine)
    if cfg['Textual'] and not cfg['LegacyTUI']:
        try:
            from textual_ui import CheckerApp
        except ImportError as exc:
            print(f'Textual недоступен: {exc}. Используется основной интерфейс.',file=sys.stderr,flush=True)
        else:
            print('Запуск Textual (Ctrl+Q — выход). Если экран не виден: Ctrl+C, затем --plain-tui.',flush=True)
            try:
                app=CheckerApp(cfg,engine); app.run()
                code=app.return_code
                if code:
                    print(f'Textual завершился с кодом {code}. Для резервного меню: --plain-tui.',file=sys.stderr,flush=True)
                return code or 0
            except (OSError,EOFError,RuntimeError) as exc:
                print(f'Ошибка Textual: {type(exc).__name__}: {exc}. Для резервного меню: --plain-tui.',file=sys.stderr,flush=True)
                return 2
    from dashboard import Dashboard
    print('Запуск полноэкранного меню (F10 — выход). Если экран не виден: Ctrl+C, затем --plain-tui.',flush=True)
    try:
        return Dashboard(cfg,engine).run()
    except (OSError,EOFError,RuntimeError) as exc:
        print(f'Ошибка терминала: {type(exc).__name__}: {exc}. Для резервного меню: --plain-tui.',file=sys.stderr,flush=True)
        return 2
    except Exception as exc:
        # NoConsoleScreenBufferError не является OSError во всех версиях prompt_toolkit.
        if type(exc).__name__!='NoConsoleScreenBufferError': raise
        print('Windows-консоль недоступна. Для резервного меню: --plain-tui.',file=sys.stderr,flush=True)
        return 2

def run(cfg,servers):
    previous=[]; round_number=0; code=0
    stop=cancellation.current.get()
    while True:
        if stop is not None and stop.is_set():return 130
        round_number+=1
        if cfg['Watch']: section(f'МОНИТОРИНГ / ЦИКЛ {round_number}')
        code,previous=scan(cfg,servers,previous)
        if code in (2,3,4,130) or not cfg['Watch'] or (cfg['WatchRounds'] and round_number>=cfg['WatchRounds']): return code
        print(f"Следующая проверка через {cfg['WatchIntervalSeconds']} с. Ctrl+C для остановки.",flush=True)
        if stop is None:time.sleep(cfg['WatchIntervalSeconds'])
        elif stop.wait(cfg['WatchIntervalSeconds']):return 130

def scan(cfg,servers,previous=None,emit=None,on_query=None,on_report=None,stop=None):
    """Один цикл с необязательными обработчиками для оконного интерфейса."""
    token=_QUIET.set(emit is not None)
    try:
        with cancellation.scope(stop):
            return _scan(cfg,servers,previous,emit,on_query,on_report)
    except cancellation.Cancelled:
        if emit: emit("Проверка остановлена; незавершённый цикл не сохранён.")
        return 130,previous or []
    finally: _QUIET.reset(token)

def _scan(cfg,servers,previous,emit,on_query,on_report):
    def print(*args,sep=' ',end='\n',**kwargs):
        if emit is None: __import__('builtins').print(*args,sep=sep,end=end,**kwargs)
        else: emit(sep.join(map(str,args))+end)
    def section(title): print('\n'+'='*60+'\n'+title+'\n'+'='*60)
    def show_query(i,n,q):
        if on_query: on_query(i,n,q)
        print(f"{progress(i,n)} {q['Provider']:<20} {q['Type']:4} {q['Transport']:4} {paint(q['Status'].ljust(12),q['Status'])} {q['DNS_ms']:9.3f} мс  {', '.join(q['Records']) or '-'}",flush=True)
    start=time.monotonic(); jobs=list(jobs_for(cfg,servers)); print(f"Domain: {cfg['Domain']} | Resolvers: {len(servers)} | Queries: {len(jobs)} | Workers: {cfg['Workers']} | Mode: {cfg['Transport']}")
    if any(r['Group']=='ISP' for r in servers): print('DNS операторов могут быть доступны только их абонентам.')
    section('01 / РАЗРЕШЕНИЕ DNS')
    queries=parallel(jobs,lambda r,k,t:query(cfg,r,k,t),cfg['Workers'],show_query)
    addresses=sorted({a for q in queries for a in q['Records']},key=lambda x:(ipaddress.ip_address(x).version,int(ipaddress.ip_address(x))))
    cache={}
    if addresses and not cfg['NoPing']:
        section('02 / ICMP УНИКАЛЬНЫХ IP')
        values=parallel([(a,) for a in addresses],lambda a:(a,ping_ip(cfg,a)),cfg['Workers'],lambda i,n,r:print(f"{progress(i,n)} {r[0]:39} {paint(r[1]['Ping'],r[1]['Ping'])} | RTT {r[1]['RTT_ms']} ms | loss {r[1]['Loss_pct']}%",flush=True)); cache=dict(values)
    ports=[]
    if addresses and cfg['Ports']:
        section('03 / ДОСТУПНОСТЬ TCP')
        ports=parallel([(a,p) for a in addresses for p in cfg['Ports']],lambda a,p:tcp_check(cfg,a,p),cfg['Workers'],lambda i,n,r:print(f"{progress(i,n)} {r['IP']}:{r['Port']} {r['Status']} {r['Connect_ms']} ms",flush=True))
    rows=[]; mismatches=0
    for q in queries:
        expected={a for a in cfg['ExpectedIPs'] if ipaddress.ip_address(a).version==(4 if q['Type']=='A' else 6)}
        state='SKIP'
        if expected:
            state='MATCH' if q['Status']=='OK' and set(q['Records'])==expected else 'DIFFERENT' if q['Status'] in ('OK','NXDOMAIN','NO_RECORDS') else 'INCONCLUSIVE'
            if state=='DIFFERENT': mismatches+=1
        q['Expected']=state
        for a,ttl in q['Records'].items() or [(None,None)]:
            rows.append(dict(q,IP=a,TTL=ttl,**cache.get(a,dict(Ping='SKIP',RTT_ms=None,Loss_pct=None))))
    unique=[dict(IP=a,Resolvers=len({q['DNS'] for q in queries if a in q['Records']}),**cache.get(a,dict(Ping='SKIP',RTT_ms=None,Loss_pct=None))) for a in addresses]
    ranking=sorted((q for q in queries if q['Status']=='OK'),key=lambda q:q['DNS_ms'])[:10]
    comparison=compare_transports(queries); directory=ROOT/Path(cfg['OutputDir']); changes,matched=compare_history(directory,cfg['Domain'],queries,cfg['AgentName'],cfg['NetworkProfile'],cfg['Interface']) if cfg['History'] else ([],0)
    auth={}; auth_cmp=[]; intercept={}
    cancellation.checkpoint()
    if cfg['Authoritative']:
        section('04 / АВТОРИТЕТНЫЕ DNS'); auth=advanced.authority(cfg,sys.modules[__name__]); auth_cmp=advanced.authority_comparison(queries,auth)
        print(f"Zone: {auth['Zone']} | Status: {auth['Status']} | Bootstrap: {auth['Bootstrap']} ({auth['Transport']})"); print(table(auth['Results'],('NS','IP','Type','Status','AA','Records'))); print('\n'.join(auth['Notes']))
    cancellation.checkpoint()
    if cfg['Interception']:
        section('05 / ПРИЗНАКИ АНОМАЛИЙ DNS'); intercept=advanced.interception(cfg,servers,queries,sys.modules[__name__]); print(f"Canary: {intercept['Canary']} | {intercept['Conclusion']}"); print(table(intercept['Signals'],('DNS','Pair','Reason'))); print(table(intercept['Probes'],('DNS','Transport','Status','DNSStatus'))); print(table(intercept['TargetComparisons'],('DNS','Type','Pair','Status')))
    cancellation.checkpoint()
    events=advanced.monitor_changes(previous or [],queries,sys.modules[__name__]) if cfg['Watch'] else []
    summary=dict(Version=VERSION,Domain=cfg['Domain'],Timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),Queries=len(queries),Successful=sum(q['Status']=='OK' for q in queries),UniqueIPs=len(addresses),ICMPReachable=sum(r['Ping'] in ('OK','PARTIAL') for r in unique),ExpectedMismatches=mismatches,TransportDifferences=sum(r['Status']=='DIFFERENT' for r in comparison),HistoryCompared=matched,HistoryChanges=len(changes),ElapsedSeconds=round(time.monotonic()-start,2),StatusCounts=dict(collections.Counter(q['Status'] for q in queries)),AuthorityZone=auth.get('Zone'),AuthorityStatus=auth.get('Status','SKIP'),AuthorityDifferences=sum(r['Status']=='DIFFERENT' for r in auth_cmp),InterceptionSignals=len(intercept.get('Signals',[])),MonitorEvents=len(events))
    agreement=answer_groups.analyze(queries)
    summary.update(AnswerGroups=len(agreement['Groups']), DivergentRecordTypes=len(agreement['DivergentTypes']), ResolverComparisonStatus=agreement['ComparisonStatus'], ResolverComparisonReasons=agreement['ComparisonReasons'], ResolverEvidenceCohorts=len(agreement['EvidenceCohorts']), TransportComparisonStatus='DIFFERENT' if any(r['Status']=='DIFFERENT' for r in comparison) else 'PARTIAL_COVERAGE' if any(r['Status']=='SAME' for r in comparison) and any(r['Status']=='INCONCLUSIVE' for r in comparison) else 'SAME' if any(r['Status']=='SAME' for r in comparison) else 'INCONCLUSIVE' if comparison else 'SKIP', InterceptionStatus=intercept.get('Conclusion','SKIP') if cfg['Interception'] else 'SKIP', HistoryStatus='COMPARED' if matched else 'NO_BASELINE' if cfg['History'] else 'SKIP')
    summary.update(Group=cfg['Group'],Transport=cfg['Transport'],RecordType=cfg['Type'],ICMPEnabled=not cfg['NoPing'],Workers=cfg['Workers'],Agent=cfg['AgentName'],Profile=cfg['NetworkProfile'],Interface=cfg['Interface'])
    findings=console_ui.assessment(summary,queries,unique,ports,intercept,cfg)
    section('06 / СВОДКА'); print('\n'.join(f'  {k}: {v}' for k,v in summary.items())); print('\n'+table(unique,('IP','Resolvers','Ping','RTT_ms','Loss_pct')))
    print('\nРЕЗУЛЬТАТЫ DNS\n'+table(rows,('Provider','DNS','Type','Transport','IP','TTL','Status','DNS_ms','Ping','Expected')))
    failures=[q for q in queries if q['Error']]
    if failures: print('\nОШИБКИ DNS\n'+table(failures,('Provider','Transport','Status','Error')))
    if ports: print('\nПОРТЫ TCP\n'+table(ports,('IP','Port','Status','Connect_ms')))
    if ranking: print('\nБЫСТРЫЕ ОТВЕТЫ\n'+table(ranking,('Provider','Type','Transport','DNS_ms')))
    print('\nГРУППЫ DNS-ОТВЕТОВ (доля среди определённых ответов каждого типа)\n'+table(agreement['Groups'],('Type','Status','IPs','Count','Resolvers','Share')))
    if comparison: print('\nСРАВНЕНИЕ ТРАНСПОРТОВ\n'+table(comparison,('DNS','Type','Pair','Status')))
    if events: print('\nСОБЫТИЯ МОНИТОРИНГА\n'+table(events,('DNS','Type','Transport','Event','Previous','Current')))
    if auth_cmp: print('\nСРАВНЕНИЕ С NS\n'+table(auth_cmp,('DNS','Type','Transport','Status','AuthorityAnswers')))
    if changes: print('\nИЗМЕНЕНИЯ ИСТОРИИ\n'+table(changes,('DNS','Type','Transport','Previous','Current')))
    if emit is None: console_ui.show_assessment(findings,cfg['Color'])
    else: print('\nОЦЕНКА\n'+'\n'.join(f"{r['Level']} | {r['Check']}: {r['Finding']} {r['Action']}" for r in findings))
    print('\nПричины расхождений: кеш, CDN, политика DNS или фильтрация. AD — утверждение резолвера, а не локальная проверка DNSSEC. Отсутствие ICMP не доказывает недоступность узла.')
    report=dict(Summary=summary,Queries=queries,Results=rows,UniqueIPs=unique,Ranking=ranking,Ports=ports,TransportComparison=comparison,Changes=changes,Html=cfg['Html'],Authority=auth,AuthorityComparison=auth_cmp,Interception=intercept,MonitorEvents=events,Assessment=findings,AnswerAgreement=agreement)
    cancellation.checkpoint()
    try: suite.enrich(cfg,report,print)
    except (OSError,ValueError,RuntimeError,sqlite3.Error) as e:
        print('Дополнительная диагностика: '+str(e)); report['NetworkError']=str(e)
    if on_report: on_report(report)
    if not cfg['NoSave']:
        try: base=write_reports(directory,report); print(f'Reports: {base}.[json,csv,txt'+(',html]' if cfg['Html'] else ']'))
        except OSError as e: print(f'Report write error: {e}',file=sys.stderr); return 2,queries
    if cfg['ExitOnMismatch'] and mismatches: return 3,queries
    if cfg['ExitOnChange'] and (events or changes): return 4,queries
    return (0 if summary['Successful'] else 1),queries

def configure_cli_stream(stream, *, explicit_encoding=False):
    """Preserve terminal/explicit encodings; use UTF-8 for redirected CLI output."""
    reconfigure = getattr(stream, 'reconfigure', None)
    if not callable(reconfigure):
        return
    options = {}
    if not stream.isatty() and not explicit_encoding:
        options['encoding'] = 'utf-8'
    if getattr(stream, 'errors', None) == 'strict':
        options['errors'] = 'backslashreplace'
    if options:
        reconfigure(**options)


if __name__=='__main__':
    for stream in (sys.stdout, sys.stderr):
        configure_cli_stream(stream, explicit_encoding=bool(os.environ.get('PYTHONIOENCODING')))
    try: raise SystemExit(main())
    except KeyboardInterrupt: raise SystemExit(130)
