"""Дополнительная лаборатория: повторные измерения, каталог и сценарии."""
import collections
import copy
import ipaddress
import math
import statistics
from urllib.parse import urlsplit


def valid_latency(value):
    return type(value) in (int,float) and 0<=value<=1e12 and math.isfinite(value)


def latency_summary(rows):
    """Учитывает только положительные ответы; ошибки не маскируются задержкой."""
    times = sorted(float(r['DNS_ms']) for r in rows if r.get('Status') == 'OK'
                   and valid_latency(r.get('DNS_ms')))
    return dict(Queries=len(rows), Successful=sum(r.get('Status')=='OK' for r in rows),
                Samples=len(times), Median_ms=round(statistics.median(times),3) if times else None,
                P95_ms=round(times[math.ceil(len(times)*.95)-1],3) if times else None,
                Min_ms=round(times[0],3) if times else None,
                Max_ms=round(times[-1],3) if times else None,
                Statuses=dict(collections.Counter(r.get('Status','UNKNOWN') for r in rows)))


def benchmark(cfg, jobs, rounds, query, stop, on_sample=lambda row: None):
    """Последовательные повторения для каждого транспорта; отмена между запросами."""
    if type(rounds) is not int or not 2<=rounds<=30:
        raise ValueError('Количество измерений: 2–30')
    from itertools import islice
    jobs=list(islice(jobs,5))
    if not 1<=len(jobs)<=4: raise ValueError('Выберите один DNS, до четырёх транспортов')
    samples=[]
    for n in range(1,rounds+1):
        for r,kind,transport in jobs:
            if stop.is_set(): return samples
            row={**query(cfg,r,kind,transport),'Sample':n}
            if stop.is_set():return samples
            samples.append(row); on_sample(row)
    return samples


def benchmark_lines(rows, engine, total=0, domain=''):
    groups=collections.defaultdict(list)
    for row in rows: groups[(row['Provider'],row['DNS'],row['Type'],row['Transport'])].append(row)
    summary=[dict(Provider=k[0],DNS=k[1],Type=k[2],Transport=k[3],**latency_summary(v)) for k,v in groups.items()]
    filled=min(30,round(30*len(rows)/max(1,total)))
    progress=f'{domain}  {"█"*filled}{"░"*(30-filled)}  {len(rows)}/{total}' if total else 'Выберите строку DNS → F11 → Бенчмарк.'
    return ['ПОВТОРНЫЕ ИЗМЕРЕНИЯ / БЕНЧМАРК', progress, 'Медиана и p95 только по успешным ответам; последовательные запросы, кеш не очищается.',
            'Исходный отчёт и история не изменяются.', '', *engine.table(summary,('Provider','Transport','Queries','Successful','Median_ms','P95_ms','Min_ms','Max_ms')).splitlines(), '',
            *engine.table(rows,('Sample','Transport','Status','DNS_ms','Records')).splitlines()]


def history_samples(store,cfg,selected,limit=100):
    """История одного запроса, одного домена, агента и сетевого профиля."""
    def ident(r):return (r.get('Provider'),r.get('DNS'),r.get('Type'),r.get('Transport'),r.get('ResolverPort',53))
    entries=store.list(limit,agent=cfg.get('AgentName','local'),profile=cfg.get('NetworkProfile','default'),domain=cfg['Domain'])
    result=[]
    for item in reversed(entries):
        report=store.get(item['id']) or {}
        if report.get('Summary',{}).get('Interface','') != cfg.get('Interface',''): continue
        row=next((r for r in report.get('Queries',[]) if ident(r)==ident(selected)),None)
        if row is not None: result.append(dict(row, Received=item['received']))
    return result


def history_lines(rows):
    stats=latency_summary(rows); high=stats['Max_ms'] or 1
    result=['ИСТОРИЯ ЗАДЕРЖЕК / выбранный DNS', 'Тот же домен, агент, профиль, интерфейс и транспорт.',
            f"Успех: {stats['Successful']}/{stats['Queries']} · медиана {stats['Median_ms']} мс · p95 {stats['P95_ms']} мс",'']
    for r in rows:
        val=r.get('DNS_ms'); ok=r.get('Status')=='OK' and valid_latency(val)
        result.append(f"{r['Received'][:19]}  {('█'*max(1,min(32,round(val/high*32)))) if ok else '—':32} {f'{val:.3f} мс' if ok else r.get('Status','UNKNOWN')}")
    return result if rows else result+['Нет сопоставимых измерений. Включите SQLite и выполните несколько проверок.']


def validate_catalog(entries,engine,cfg):
    """Редактирование каталога атомарно; запрещаем неоднозначные дубликаты."""
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(entries,list) or not 1<=len(entries)<=200: raise ValueError('Каталог: 1–200 записей')
    normalized=[]; names=set(); identities=set()
    for r in entries:
        checkpoint()
        if not isinstance(r,dict): raise ValueError('Запись DNS должна быть объектом')
        row=copy.deepcopy(r)
        if row.get('Group') not in engine.GROUPS[1:]:raise ValueError('Выберите допустимую группу DNS')
        name=row.get('Name','')
        if not isinstance(name,str) or not 1<=len(name.strip())<=100 or any(not c.isprintable() for c in name): raise ValueError('Имя DNS: 1–100 печатных символов')
        row['Name']=name.strip()
        if row['Name'].casefold() in names: raise ValueError('Имя DNS должно быть уникальным')
        names.add(row['Name'].casefold())
        if row.get('DNS')!='SYSTEM': row['DNS']=engine.ip(row.get('DNS',''))
        for key in ('DoH','DoT'):
            if not row.get(key):row.pop(key,None)
        if row['DNS']=='SYSTEM' and (row.get('DoH') or row.get('DoT')):raise ValueError('Для системного DNS нельзя задать DoH/DoT')
        if row.get('DoH'):
            url=row['DoH']
            if not isinstance(url,str) or len(url)>4096 or '\\' in url or '#' in url or any(c.isspace() or not c.isprintable() for c in url):raise ValueError('Некорректный URL DoH')
            u=urlsplit(url);port=u.port
            if u.scheme!='https' or not u.hostname or u.username is not None or u.password is not None or port==0:raise ValueError('DoH: HTTPS URL без учётных данных и фрагмента')
        if row.get('DoT'):
            host=row['DoT']; import re
            if not isinstance(host,str) or len(host)>253 or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?',s) for s in host.rstrip('.').split('.')): raise ValueError('DoT: имя TLS-сервера без схемы и порта')
        identity=(row['DNS'],row.get('Port',cfg['Port']),row.get('DoH'),row.get('DoT'),row.get('DoTPort',853))
        if identity in identities:raise ValueError('Дублирующийся адрес/транспорт DNS')
        identities.add(identity); normalized.append(row)
    engine.select_resolvers({**cfg,'Resolvers':normalized,'Group':'All','Server':[]})
    if cfg.get('Authoritative') and cfg.get('AuthorityTransport') in ('DoH','DoT') and not any(r['DNS']==cfg['AuthorityResolver'] and r.get(cfg['AuthorityTransport']) for r in normalized):
        raise ValueError('Сначала выберите другой bootstrap DNS для авторитетных запросов или выключите эту проверку')
    checkpoint()
    return normalized


def apply_scenario(cfg,scenario,router=None):
    """Сценарии только готовят настройки; не меняют VPN, маршруты или роутер."""
    common=dict(TcpOnly=False,History=True,Html=True,Watch=False,NoSave=False,PublicIP=False,Trace=False,Route=False,HTTP=False,PinnedHTTPS=False,ASN=False,Authoritative=False,Interception=False,WANIPv4='',Ports=[],SQLite=True)
    settings={
        'router':dict(Group='All',Type='Both',Transport='All',NoPing=False,PublicIP=True,Authoritative=True,Interception=True,Trace=True,Route=True,SQLite=True),
        'vpn-direct':dict(Group='All',Type='Both',Transport='All',NoPing=False,PublicIP=True,Authoritative=True,Interception=True,Trace=True,Route=True,HTTP=True,SQLite=True,NetworkProfile='direct'),
        'vpn-tunnel':dict(Group='All',Type='Both',Transport='All',NoPing=False,PublicIP=True,Authoritative=True,Interception=True,Trace=True,Route=True,HTTP=True,SQLite=True,NetworkProfile='vpn'),
        'website':dict(Type='Both',Transport='All',NoPing=False,Authoritative=True,HTTP=True,PinnedHTTPS=True,Ports=[80,443]),
    }
    if scenario not in settings:raise ValueError('Неизвестный сценарий')
    result={**cfg,**common,**settings[scenario]}
    if scenario=='router' and router:
        result['Server']=list(dict.fromkeys([str(ipaddress.ip_address(router)),*cfg.get('Server',[])]))
    return result


def nat64_candidates(addresses):
    """RFC 7050/6052: извлекаем кандидаты Pref64 из адресов ipv4only.arpa."""
    found=collections.defaultdict(set)
    for raw in addresses:
        try:a=ipaddress.IPv6Address(raw)
        except ValueError:continue
        b=a.packed
        for bits in (32,40,48,56,64,96):
            n=bits//8
            if bits==96: v=b[12:16]
            else:
                if b[8]!=0:continue
                v=b[n:8]+b[9:9+4-(8-n)]
            if v in (b'\xc0\x00\x00\xaa',b'\xc0\x00\x00\xab'):
                found[str(ipaddress.IPv6Network((a,bits),strict=False))].add(str(ipaddress.IPv4Address(v)))
    return [dict(Prefix=k,EmbeddedIPv4=sorted(v),BothMarkers=len(v)==2) for k,v in sorted(found.items())]


def dns64_check(cfg,engine):
    """Проверка системного резолвера; не доказывает достижимость NAT64-шлюза."""
    r=dict(Name='Системный DNS',DNS='SYSTEM',Group='System',Port=53)
    q=engine.query({**cfg,'Domain':'ipv4only.arpa','Dnssec':False},r,'AAAA','Auto')
    candidates=nat64_candidates(q.get('Records',{})) if q['Status']=='OK' else []
    return dict(Status='PREFIX_CANDIDATE' if candidates else 'NOT_OBSERVED' if q['Status']=='NO_RECORDS' else 'INCONCLUSIVE',Prefixes=candidates,Query=q,
                Detail='Синтез AAAA — признак DNS64; доступность NAT64 и маршрут не подтверждены. Системный DNS может отличаться от DNS отдельных приложений.')


def system_dns_audit(expected,engine):
    """Список настроенных DNS; это не тест реального DNS-трафика приложений."""
    import dns.resolver
    wanted={engine.ip(x) for x in engine.split(expected)}
    observed=[]
    for entry in dns.resolver.Resolver().nameservers:
        try: observed.append(engine.ip(str(entry)))
        except ValueError: observed.append(str(entry))
    outside=sorted(set(observed)-wanted) if wanted else []
    missing=sorted(wanted-set(observed))
    return dict(Status='INCONCLUSIVE' if not observed or not wanted else 'DIFFERENT' if outside or missing else 'MATCH',Configured=observed,Expected=sorted(wanted),Outside=outside,Missing=missing,
                Detail='Сравнивается конфигурация резолверов, а не пакеты. Локальный DNS-прокси, браузерный DoH и split DNS могут менять фактический маршрут; утечка не доказана.')
