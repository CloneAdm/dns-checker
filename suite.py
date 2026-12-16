"""Сбор дополнительных измерений и сохранение единого отчёта."""
import ipaddress
import json
import os
from pathlib import Path
import uuid
import time
from urllib.parse import urlsplit
import network_tools as net
import observability as obs
import dns_trace
import cancellation

DEFAULTS=dict(PublicIP=False, PublicIPv4URL='https://api.ipify.org', PublicIPv6URL='https://api6.ipify.org', WANIPv4='', Trace=False, TraceBudget=45, Route=False, RouteMode='Traceroute', RouteHops=20, RouteCycles=3, RouteBudget=45, HTTP=False, PinnedHTTPS=False, HTTPURLs=[], TLSWarnDays=30, Interface='', InterfaceFamily=4, NetworkTimeout=5, NetworkMaxIPs=4, ASN=False, SQLite=False, Database='data/history.sqlite3', RetentionDays=90, Telegram=False, Webhook=False, AgentName='local', NetworkProfile='default', CollectorURL='', LegacyTUI=False, Textual=False)
FLAGS={'public-ip':'PublicIP','trace':'Trace','route':'Route','http':'HTTP','asn':'ASN','sqlite':'SQLite','telegram':'Telegram','webhook':'Webhook','legacy-tui':'LegacyTUI','textual':'Textual','pinned-https':'PinnedHTTPS'}
VALUES={'wan-ip':'WANIPv4','interface':'Interface','interface-family':'InterfaceFamily','network-timeout':'NetworkTimeout','network-profile':'NetworkProfile','agent-name':'AgentName','collector':'CollectorURL','database':'Database','route-mode':'RouteMode','http-url':'HTTPURLs'}


def add_args(p):
    for flag,key in FLAGS.items(): p.add_argument('--'+flag,action='store_true',default=None,help={'public-ip':'Внешние IPv4/IPv6','trace':'Итеративный DNS Trace','route':'Traceroute / MTR','http':'HTTP, HTTPS и TLS','asn':'ASN через RIPEstat','sqlite':'История SQLite','telegram':'Telegram при изменениях','legacy-tui':'Основной полноэкранный интерфейс prompt_toolkit','textual':'Экспериментальный интерфейс Textual','pinned-https':'HTTPS к каждому IP с исходным Host и SNI'}.get(flag))
    for flag,key in VALUES.items(): p.add_argument('--'+flag,**({'type':int} if key in ('InterfaceFamily','NetworkTimeout') else {'action':'append'} if key=='HTTPURLs' else {}))
    p.add_argument('--network-full',action='store_true',help='Все дополнительные сетевые проверки (внешние сервисы)')
    p.add_argument('--interfaces',action='store_true',help='Список сетевых интерфейсов')


def validate_http_url(url):
    if not isinstance(url,str) or not url or any(c.isspace() or ord(c)<32 or ord(c)==127 for c in url):
        raise ValueError('Некорректный HTTP(S) URL')
    u=urlsplit(url)
    if u.scheme not in ('http','https') or not u.hostname or u.username is not None or u.password is not None:
        raise ValueError('Требуется HTTP(S) URL без учётных данных')
    if u.port is not None and not 1<=u.port<=65535:raise ValueError('Некорректный HTTP порт')
    return u


def apply(cfg,a):
    for flag,key in {**FLAGS,**VALUES}.items():
        v=getattr(a,flag.replace('-','_'));
        if v is not None: cfg[key]=v
    if a.network_full: cfg.update(PublicIP=True,Trace=True,Route=True,HTTP=True,ASN=True,SQLite=True)
    cfg['ListInterfaces']=a.interfaces
    if cfg['WANIPv4']: cfg['WANIPv4']=str(ipaddress.IPv4Address(cfg['WANIPv4'])); cfg['PublicIP']=True
    if cfg['CollectorURL']: cfg['CollectorURL']=obs.collector_address(cfg['CollectorURL'])
    if cfg['Telegram'] or cfg['Webhook'] or cfg['CollectorURL']: cfg['SQLite']=True
    for key in FLAGS.values():
        if type(cfg[key]) is not bool: raise ValueError(key+': требуется логическое значение')
    for key,low,high in [('NetworkTimeout',1,30),('TraceBudget',1,180),('RouteBudget',1,180),('RouteHops',1,64),('RouteCycles',1,10),('TLSWarnDays',1,365),('NetworkMaxIPs',1,16),('RetentionDays',1,3650)]:
        if type(cfg[key]) is not int or not low<=cfg[key]<=high: raise ValueError(key+': недопустимое значение')
    if cfg['InterfaceFamily'] not in (4,6) or cfg['RouteMode'] not in ('Traceroute','MTR'): raise ValueError('Некорректное семейство или режим маршрута')
    if cfg['Interface']: net.source_for(cfg['Interface'],cfg['InterfaceFamily'])
    if not all(isinstance(cfg[k],str) and obs.NAME.fullmatch(cfg[k]) for k in ('AgentName','NetworkProfile')): raise ValueError('Некорректное имя агента или профиля')
    if not isinstance(cfg['HTTPURLs'],list) or len(cfg['HTTPURLs'])>8: raise ValueError('Не более восьми URL')
    for url in cfg['HTTPURLs']+[cfg['PublicIPv4URL'],cfg['PublicIPv6URL']]:
        u=validate_http_url(url)
        if url in (cfg['PublicIPv4URL'],cfg['PublicIPv6URL']) and u.scheme!='https': raise ValueError('Сервисы внешнего IP требуют HTTPS')
    return cfg


def enrich(cfg,report,emit):
    if not any(cfg.get(k) for k in ('PublicIP','Trace','Route','HTTP','PinnedHTTPS','ASN','Interface','SQLite','Telegram','Webhook','CollectorURL')): return
    started=time.monotonic()
    def checked(fn,*args,**kwargs):
        cancellation.checkpoint()
        return fn(*args,**kwargs)
    net_result=dict(Interface=cfg['Interface'],Profile=cfg['NetworkProfile'],Agent=cfg['AgentName']); report['Network']=net_result
    cancellation.checkpoint()
    if cfg['PublicIP']:
        emit('Внешние адреса IPv4/IPv6…'); net_result['PublicIPs']=net.public_ips(cfg)
        net_result['NAT']=net.nat_assessment(cfg['WANIPv4'],next((r['IP'] for r in net_result['PublicIPs'] if r['Family']==4 and r['Status']=='OK'),None))
    cancellation.checkpoint()
    if cfg['Trace']:
        emit('Итеративный DNS Trace…'); source=None
        if cfg['Interface']:
            try: source=net.source_for(cfg['Interface'],cfg['InterfaceFamily'])
            except ValueError: source=False
        net_result['Trace']=[dict(Type=k,**(dns_trace.trace(cfg['Domain'],k,cfg['DnsTimeoutSeconds'],cfg['TraceBudget'],source=source) if source is not False else {'Status':'UNSUPPORTED','Steps':[],'Records':[]})) for k in (('A','AAAA') if cfg['Type']=='Both' else (cfg['Type'],))]
    ips=[r['IP'] for r in report['UniqueIPs']][:cfg['NetworkMaxIPs']]
    cancellation.checkpoint()
    if cfg['Route']:
        emit('Проверка маршрутов…'); net_result['Routes']=[checked(net.route_check,cfg,ip) for ip in ips]
    cancellation.checkpoint()
    if cfg['HTTP']:
        emit('Проверка HTTP / HTTPS и TLS…'); net_result['HTTP']=[checked(net.web_check,cfg,u) for u in (cfg['HTTPURLs'] or ['http://'+cfg['Domain'],'https://'+cfg['Domain']])]
    cancellation.checkpoint()
    if cfg['PinnedHTTPS']:
        emit('Прямой HTTPS к полученным IP с проверкой Host/SNI…')
        net_result['PinnedHTTPS']=[checked(net.pinned_https,cfg,ip,cfg['Domain']) for ip in ips]
    cancellation.checkpoint()
    if cfg['ASN']:
        emit('Запрос ASN через RIPEstat…'); net_result['ASN']=[checked(net.asn_lookup,cfg,ip) for ip in list(dict.fromkeys(ips+[r['IP'] for r in net_result.get('PublicIPs',[]) if r['Status']=='OK']))[:cfg['NetworkMaxIPs']]]
    if cfg['Interface']: net_result['BindingNote']='Привязка к исходному IP; системный выбор маршрута и разрешение имён ОС сохраняются. ICMP с привязкой не выполняется.'
    net_result['ElapsedSeconds']=round(time.monotonic()-started,2)
    report['Summary']['ElapsedSeconds']=round(report['Summary'].get('ElapsedSeconds',0)+net_result['ElapsedSeconds'],2)
    findings=report.setdefault('Assessment',[])
    def finding(level,name,detail,action=''):
        findings.append(dict(Level=level,Check=name,Finding=detail,Action=action))
    if 'NAT' in net_result:
        nat=net_result['NAT']; finding('GOOD' if nat['Status']=='PUBLIC_MATCH' else 'INCONCLUSIVE' if nat['Status']=='INCONCLUSIVE' else 'WARN','WAN / NAT',nat['Detail'],'Сопоставьте WAN и внешний IP в одной сетевой схеме.')
    for t in net_result.get('Trace',[]): finding('GOOD' if t['Status']=='OK' else 'INFO' if t['Status']=='NXDOMAIN' else 'INCONCLUSIVE','DNS Trace '+t['Type'],t['Status'],'Проверьте делегирование и доступность UDP/TCP 53.')
    for row in net_result.get('HTTP',[]):
        finding('GOOD' if row['Status']=='OK' else 'WARN','HTTP '+row['URL'],str(row.get('HTTPStatus',row['Status'])))
        if 'TLS' in row:
            tls=row['TLS']; finding('GOOD' if tls['Status']=='OK' else 'WARN','TLS '+row['URL'],str(tls.get('Days',tls['Status']))+' — '+tls['Status'],'Проверьте сертификат и доверенную цепочку при отклонениях.')
    for row in net_result.get('PinnedHTTPS',[]):
        finding('GOOD' if row['Status']=='OK' else 'WARN','HTTPS '+row['IP'],str(row.get('HTTPStatus',row['Status'])), 'HEAD проверяет доступность HTTP-заголовков, а не загрузку всей страницы.')
    emit(json.dumps(net_result,ensure_ascii=False,indent=2))
    cancellation.checkpoint()
    if cfg['NoSave']: return
    if cfg['SQLite']:
        store=obs.Store(Path(cfg['Database']))
        try:
            old=store.latest(cfg['AgentName'],cfg['NetworkProfile'],cfg['Domain'])
            if old is not None:obs.validate_report(old)
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            old=None;emit('Повреждённая история: сравнение пропущено, новый отчёт будет сохранён.')
        try:comparison=obs.compare_reports(old,report) if old else None
        except ValueError:
            comparison=None;emit('История неоднозначна: сравнение пропущено, новый отчёт будет сохранён.')
        if comparison: net_result['ProfileChanges']=comparison
        import notification_queue
        from incidents import events
        compatible_change=any(kind=='DNS_IP_CHANGED' for kind,_ in events(old,report))
        try: notification=notification_queue.event(cfg,report,comparison if compatible_change else None)
        except ValueError:
            notification=None; emit('Webhook: проверьте настройки окружения; отчёт будет сохранён.')
        import telegram_queue
        try: telegram_notice=telegram_queue.event(cfg,report,comparison if compatible_change else None)
        except ValueError:
            telegram_notice=None; emit('Telegram: проверьте настройки окружения; отчёт будет сохранён.')
        run_id=store.put(report,cfg['AgentName'],cfg['NetworkProfile'],collector=cfg['CollectorURL'] or None,notification=notification,telegram_notice=telegram_notice); store.prune(cfg['RetentionDays']); emit('SQLite: '+run_id)
        for label,fn in [('Telegram',lambda:emit('Telegram: '+json.dumps(telegram_queue.deliver(store,cfg),ensure_ascii=False)) if cfg['Telegram'] else None),('Webhook',lambda:emit('Webhook: '+json.dumps(notification_queue.deliver(store,cfg),ensure_ascii=False)) if cfg['Webhook'] else None),('Агент',lambda:emit('Очередь агента: '+json.dumps(store.deliver(cfg),ensure_ascii=False)) if cfg['CollectorURL'] else None)]:
            try: fn()
            except Exception as e: emit(label+': доставка не выполнена ('+type(e).__name__+'). Отчёт сохранён локально.')
