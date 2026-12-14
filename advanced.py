"""Дополнительная диагностика; при импорте сетевые запросы не выполняются."""
import collections
import cancellation
import html
import ipaddress
import secrets
import time

DEFINITIVE = {'OK', 'NXDOMAIN', 'NO_RECORDS'}


def authority(cfg, engine):
    """Находит ближайшую зону через рекурсивный DNS и опрашивает её NS с RD=0."""
    dns = engine.load_dns()
    import dns.name
    resolver = next((r for r in cfg['Resolvers'] if r['DNS'] == cfg['AuthorityResolver']),
                    dict(DNS=cfg['AuthorityResolver'], Name='Authority bootstrap', Group='Custom'))
    transport = cfg['AuthorityTransport']
    results, discovery = [], []
    deadline = time.monotonic() + cfg['AuthorityBudgetSeconds']

    def exchange(q, r, mode):
        remaining = min(cfg['DnsTimeoutSeconds'], deadline - time.monotonic())
        if remaining <= 0:
            raise TimeoutError('authority budget exhausted')
        response, _, actual = engine.exchange(dns, q, r, mode, remaining, cfg)
        if not q.is_response(response) or response.flags & dns.flags.TC:
            raise ValueError('invalid or truncated DNS response')
        return response, actual

    def recursive(name, kind):
        q = dns.message.make_query(name, kind)
        return exchange(q, resolver, transport)[0]

    name = dns.name.from_text(cfg['Domain'] + '.')
    zone, targets = None, []
    # Запрос NS для каждого родительского имени. CNAME не является делегированием.
    for _ in range(min(len(name.labels), cfg['AuthorityMaxLabels'])):
        cancellation.checkpoint()
        try:
            r = recursive(name, 'NS')
            if r.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                targets = sorted({x.target.to_text() for rr in r.answer if rr.name == name and rr.rdtype == dns.rdatatype.NS for x in rr})
                if targets:
                    zone = name.to_text(); break
            else:
                discovery.append(f'{name}: {dns.rcode.to_text(r.rcode())}')
        except Exception as exc:
            discovery.append(f'{name}: {type(exc).__name__}: {exc}')
            if time.monotonic() >= deadline: break
        if name == dns.name.root: break
        name = name.parent()
    if not zone:
        return dict(Zone=None, Bootstrap=resolver['DNS'], Transport=transport, Status='INCONCLUSIVE', Nameservers=[], Results=[], Notes=discovery or ['No NS RRset discovered'])
    kinds = ('A','AAAA') if cfg['Type']=='Both' else (cfg['Type'],)
    # Проверяем оба семейства адресов с ограничением числа адресов каждого NS.
    for ns in targets[:cfg['AuthorityMaxNS']]:
        if time.monotonic() >= deadline: break
        addresses = []
        for kind in ('A','AAAA'):
            cancellation.checkpoint()
            try:
                r = recursive(ns, kind)
                _, records, _ = engine.extract_response(dns, r, kind, ns.rstrip('.'))
                addresses.extend(records)
            except Exception as exc: discovery.append(f'{ns} {kind}: {type(exc).__name__}: {exc}')
        # В лаборатории NS может иметь частный или зарезервированный адрес;
        # без явного разрешения опрашиваем только публичные адреса.
        addresses = [a for a in dict.fromkeys(addresses) if cfg['AuthorityAllowPrivate'] or ipaddress.ip_address(a).is_global]
        if not addresses:
            discovery.append(f'{ns}: no permitted NS addresses'); continue
        for addr in addresses[:cfg['AuthorityMaxIPsPerNS']]:
            for kind in kinds:
                cancellation.checkpoint()
                if time.monotonic() >= deadline: break
                q = dns.message.make_query(cfg['Domain']+'.', kind, want_dnssec=cfg['Dnssec'])
                q.flags &= ~dns.flags.RD
                start = time.monotonic(); records = {}; aliases = []; aa = False; error = ''; actual = 'Auto'
                try:
                    r, actual = exchange(q, dict(DNS=addr, Port=cfg['AuthorityPort']), 'Auto')
                    aa = bool(r.flags & dns.flags.AA)
                    status, records, aliases = engine.extract_response(dns,r,kind,cfg['Domain'])
                    if not aa: status='NOT_AUTHORITATIVE'; records={}
                    elif aliases: status='CNAME_CHAIN'; records={}  # не сравниваем конечный рекурсивный IP с авторитетным псевдонимом
                    elif status=='NO_RECORDS' and not any(rr.rdtype==dns.rdatatype.SOA for rr in r.authority): status='INCONCLUSIVE'
                except (TimeoutError,dns.exception.Timeout) as exc: status='TIMEOUT'; error=str(exc)
                except Exception as exc: status='ERROR'; error=f'{type(exc).__name__}: {exc}'
                results.append(dict(NS=ns,IP=addr,Type=kind,Status=status,AA=aa,Records=records,CNAME=aliases,Transport=actual,DNS_ms=round((time.monotonic()-start)*1000,1),Error=error[:300]))
    if len(targets)>cfg['AuthorityMaxNS']: discovery.append('NS list truncated by AuthorityMaxNS')
    if time.monotonic()>=deadline: discovery.append('Authority time budget exhausted')
    return dict(Zone=zone,Bootstrap=resolver['DNS'],Transport=transport,Status='OK' if any(x['AA'] and x['Status'] in DEFINITIVE|{'CNAME_CHAIN'} for x in results) else 'INCONCLUSIVE',Nameservers=targets,Results=results,Notes=discovery)


def authority_comparison(queries, auth):
    out=[]
    for q in queries:
        candidates=[r for r in auth.get('Results',[]) if r['Type']==q['Type'] and r['AA'] and r['Status'] in DEFINITIVE]
        signatures={(r['Status'],tuple(sorted(r['Records']))) for r in candidates}
        if not signatures or q['Status'] not in DEFINITIVE: status='INCONCLUSIVE'
        elif len(signatures)>1: status='AUTHORITY_DIVERGENT'
        else: status='SAME' if (q['Status'],tuple(sorted(q['Records']))) in signatures else 'DIFFERENT'
        out.append(dict(DNS=q['DNS'],Type=q['Type'],Transport=q['Transport'],Status=status,AuthorityAnswers=len(candidates)))
    return out


def interception(cfg, servers, queries, engine):
    """Сравнивает транспорты и случайное имя в зарезервированной зоне .invalid.
    Положительный ответ — аномалия, а не доказательство перехвата.
    """
    domain=secrets.token_hex(12)+'.invalid'
    cc={**cfg,'Domain':domain}
    jobs=[]
    for r in servers:
        for t in ('UDP','TCP','DoH','DoT'):
            if t in ('DoH','DoT') and not r.get(t): continue
            jobs.append((r,'A',t))
    results=engine.parallel(jobs,lambda r,k,t:engine.query(cc,r,k,t),cfg['Workers'],lambda i,n,q:None)
    probes=[]
    for q in results:
        status='EXPECTED' if q['Status']=='NXDOMAIN' else 'POSITIVE_INVALID' if q['Status']=='OK' and q['Records'] else 'UNEXPECTED_RESPONSE' if q['Status']=='NO_RECORDS' or q.get('CNAME') else 'INCONCLUSIVE'
        probes.append(dict(DNS=q['DNS'],Provider=q['Provider'],Transport=q['Transport'],Status=status,DNSStatus=q['Status'],Records=q['Records'],Error=q['Error']))
    # Дополняем пары транспортов даже при основной проверке в режиме Auto/UDP.
    existing={(q['DNS'],q.get('ResolverPort',53),q['Type'],q['Transport']) for q in queries}
    kinds=('A','AAAA') if cfg['Type']=='Both' else (cfg['Type'],)
    extra=[]
    for r in servers:
        if not (r.get('DoH') or r.get('DoT')): continue
        for k in kinds:
            for t in ('UDP','TCP','DoH','DoT'):
                if t in ('DoH','DoT') and not r.get(t): continue
                if (r['DNS'],r.get('Port',cfg['Port']),k,t) not in existing: extra.append((r,k,t))
    target_extra=engine.parallel(extra,lambda r,k,t:engine.query(cfg,r,k,t),cfg['Workers'],lambda i,n,q:None)
    differences=engine.compare_transports([*queries,*target_extra])
    signals=[dict(DNS=r['DNS'],Type='A',Pair=r['Transport'],Status='ANOMALY',Reason='Positive answer for reserved .invalid name') for r in probes if r['Status']=='POSITIVE_INVALID']
    signals += [dict(DNS=r['DNS'],Type=r['Type'],Pair=r['Pair'],Status='ANOMALY',Reason='Plain/secure DNS answers differ') for r in differences if r['Status']=='DIFFERENT']
    return dict(Canary=domain,Probes=probes,TargetComparisons=differences,Signals=signals,Conclusion='ANOMALY' if signals else 'NO_POSITIVE_SIGNAL' if probes and all(p['Status']=='EXPECTED' for p in probes) else 'PARTIAL_COVERAGE' if any(p['Status']=='EXPECTED' for p in probes) else 'INCONCLUSIVE')


def monitor_changes(previous, current, engine):
    old={engine.key(q):q for q in previous}; changes=[]
    for q in current:
        k=engine.key(q)
        if k not in old: continue
        p=old[k]
        if engine.signature(p)!=engine.signature(q):
            state='IP_CHANGE' if p['Status'] in DEFINITIVE and q['Status'] in DEFINITIVE and set(p['Records'])!=set(q['Records']) else 'STATUS_CHANGE'
            changes.append(dict(DNS=q['DNS'],Type=q['Type'],Transport=q['Transport'],Event=state,Previous=str(engine.signature(p)),Current=str(engine.signature(q))))
    return changes


def charts(report):
    """Автономные HTML-графики на элементах meter (без JS и CDN)."""
    esc=lambda x:html.escape(str(x),quote=True)
    def bar(title,items):
        if not items: return ''
        maximum=max(1,max(v for _,v in items))
        return '<section class="chart"><h2>'+esc(title)+'</h2>'+''.join('<div class="bar"><span>'+esc(label)+'</span><meter min="0" max="'+str(maximum)+'" value="'+str(v)+'"></meter><b>'+esc(v)+'</b></div>' for label,v in items)+'</section>'
    status=collections.Counter(q['Status'] for q in report.get('Queries',[]))
    latency=[(q['Provider']+' / '+q['Type']+' / '+q['Transport'],q['DNS_ms']) for q in report.get('Ranking',[])]
    ips=[(q['IP'],q['Resolvers']) for q in report.get('UniqueIPs',[])]
    port=collections.Counter(q['Status'] for q in report.get('Ports',[]))
    return '<div class="charts">'+bar('Статусы DNS / число запросов',list(status.items()))+bar('Быстрые ответы DNS / мс',latency)+bar('Совпадение IP / резолверы',ips)+bar('Статусы TCP / проверка портов',list(port.items()))+'</div>'


def tui(cfg, servers, run, engine, read=input):
    """Резервное построчное меню для SSH и Windows без curses."""
    if not sys_tty() and read is input:
        print('TUI requires an interactive terminal. Use CLI flags for automation.'); return 2
    cfg=dict(cfg); last=None
    while True:
        import console_ui
        console_ui.menu(cfg,engine.VERSION)
        try: choice=read('> ').strip().lower()
        except EOFError: return 0
        if choice in ('q','quit'): return 0
        try:
            if choice=='1':
                raw=read('Domain: ').strip().rstrip('.').encode('idna').decode().lower()
                if not raw or len(raw)>253 or not all(engine.re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?',x) for x in raw.split('.')): raise ValueError('invalid domain')
                cfg['Domain']=raw
            elif choice in ('2','3','4'):
                k,opts={'2':('Group',engine.GROUPS),'3':('Type',engine.TYPES),'4':('Transport',engine.TRANSPORTS)}[choice]
                v=read('/'.join(opts)+': ').strip(); v=next((x for x in opts if x.lower()==v.lower()),None)
                if v is None: raise ValueError('invalid choice')
                cfg[k]=v
                if k=='Transport': cfg['TcpOnly']=False
            elif choice=='5':
                n=int(read('Workers (1-32): '))
                if not 1<=n<=32: raise ValueError('out of range')
                cfg['Workers']=n
            elif choice=='6': cfg['NoPing']=not cfg['NoPing']
            elif choice=='7':
                ports=list(dict.fromkeys(int(x) for x in engine.split(read('Ports, comma-separated; empty disables: '))))
                if len(ports)>20 or any(not 1<=x<=65535 for x in ports): raise ValueError('invalid ports')
                cfg['Ports']=ports
            elif choice=='8': cfg['Authoritative']=not cfg['Authoritative']
            elif choice=='9': cfg['Interception']=not cfg['Interception']
            elif choice=='c':
                cfg['Server']=list(dict.fromkeys(engine.ip(x) for x in engine.split(read('Resolver IPs, comma-separated: '))))
                if cfg['Server']: cfg['Group']='Custom'
            elif choice=='e': cfg['ExpectedIPs']=sorted(set(engine.ip(x) for x in engine.split(read('Expected IPs, comma-separated (empty disables): '))))
            elif choice=='d': cfg['Dnssec']=not cfg['Dnssec']
            elif choice=='t':
                proposed={}
                for key,lo,hi in [('Count',1,20),('TimeoutMs',100,15000),('DnsTimeoutSeconds',1,30),('DnsTries',1,5),('ConnectTimeoutMs',100,15000)]:
                    raw=read(f'{key} [{cfg[key]}] ({lo}-{hi}): ').strip()
                    n=int(raw) if raw else cfg[key]
                    if not lo<=n<=hi: raise ValueError(f'{key} out of range')
                    proposed[key]=n
                cfg.update(proposed)
            elif choice=='o':
                for key in ('History','Html','NoSave','Color'):
                    raw=read(f'{key} [{cfg[key]}] (y/n, Enter keeps): ').strip().lower()
                    if raw not in ('','y','n'): raise ValueError('use y or n')
                    if raw: cfg[key]=raw=='y'
                cfg['OutputDir']=read(f"Report directory [{cfg['OutputDir']}]: ").strip() or cfg['OutputDir']
            elif choice=='p':
                mode=read('Preset quick/full/ddns: ').strip().lower()
                if mode=='quick': cfg.update(Transport='Auto',TcpOnly=False,Authoritative=False,Interception=False,NoPing=True)
                elif mode=='full': cfg.update(Transport='All',TcpOnly=False,Authoritative=True,Interception=True,NoPing=False)
                elif mode=='ddns': cfg.update(Transport='Auto',TcpOnly=False,Authoritative=True,Interception=False,History=True,NoPing=False)
                else: raise ValueError('unknown preset')
            elif choice=='s':
                import json
                path=engine.ROOT/'config.local.json'
                if read(f'Write local settings to {path.name}? (y/N): ').strip().lower()=='y':
                    old=json.loads(path.read_text(encoding='utf-8-sig')) if path.exists() else {}
                    keys=('Domain','Group','Type','Transport','TcpOnly','Workers','Count','TimeoutMs','DnsTimeoutSeconds','DnsTries','ConnectTimeoutMs','NoPing','Ports','Authoritative','Interception','Server','ExpectedIPs','History','Html','NoSave','Color','OutputDir','Dnssec','WatchIntervalSeconds')
                    old.update({k:cfg[k] for k in keys}); tmp=path.with_suffix('.json.tmp'); tmp.write_text(json.dumps(old,indent=2,ensure_ascii=False)+'\n',encoding='utf-8'); tmp.replace(path)
                    print('Local settings saved (not tracked by Git).')
            elif choice in ('r','w','l'):
                selected=engine.select_resolvers(cfg)
                if not selected: raise ValueError('no resolvers selected; set Server in config for Custom')
                if choice=='l': print(engine.table(selected,('Group','Name','DNS','DoH','DoT'))); read('Enter to continue '); continue
                rounds=1; interval=cfg['WatchIntervalSeconds']
                if choice=='w':
                    rounds=int(read('Rounds (0=until stopped, max 1000): ')); interval=int(read('Interval seconds (5-86400): '))
                    if not 0<=rounds<=1000 or not 5<=interval<=86400: raise ValueError('out of range')
                if choice=='w': cfg['WatchIntervalSeconds']=interval
                try: last=run({**cfg,'Watch':choice=='w','WatchRounds':rounds,'WatchIntervalSeconds':interval},selected)
                except KeyboardInterrupt: print('\nRun stopped.')
                read(f'Exit code: {last}. Enter to continue ')
            else: print('Unknown choice')
        except (ValueError,UnicodeError,OSError) as exc: print(f'Invalid input: {exc}')
        except EOFError: return 0


def sys_tty():
    import sys
    return sys.stdin.isatty() and sys.stdout.isatty()
