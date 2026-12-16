"""Команды эксплуатационного центра; никакого исполнения удалённых команд."""
from pathlib import Path
import json
import sys

ACTIONS={'db-export','anchors-compare','anchors-review','anchors-stage','db-audit','leak-log','ddr-verify','doctor','dnssec-chain','ddr','leak-tcp','route-compare','schedule','router-import','local-network','catalog-audit','notification-status','notification-retry','network-snapshot','network-diff','db-check','db-backup','db-restore','router-relay','rules-check','telegram-status','telegram-retry','incident-set','incident-history','availability','db-maintain','heartbeat','agent-health','overview'}


def add(sub):
    p=sub.add_parser('anchors-compare',help='Сравнить два независимо проверенных пакета ключей');p.add_argument('current',type=Path);p.add_argument('candidate',type=Path);p.add_argument('--root-ca',type=Path,required=True);p.add_argument('--root-ca-sha256',required=True);p.add_argument('--current-sha256');p.add_argument('--candidate-sha256')
    p=sub.add_parser('anchors-review',help='Повторно проверить локальный подписанный пакет ключей');p.add_argument('path',type=Path);p.add_argument('--root-ca',type=Path,required=True);p.add_argument('--root-ca-sha256',required=True);p.add_argument('--bundle-sha256')
    p=sub.add_parser('anchors-stage',help='Загрузить подписанные корневые ключи IANA в новый ZIP');p.add_argument('output',type=Path);p.add_argument('--root-ca',type=Path,required=True);p.add_argument('--root-ca-sha256',required=True)
    p=sub.add_parser('db-export',help='Локальный JSONL в новый файл; содержимое отчёта только по явному флагу');p.add_argument('source',type=Path);p.add_argument('destination',type=Path);p.add_argument('--limit',type=int,default=1000);p.add_argument('--agent');p.add_argument('--profile');p.add_argument('--domain');p.add_argument('--include-payload',action='store_true')
    p=sub.add_parser('db-audit',help='Проверить согласованность сводок SQLite без изменения базы');p.add_argument('source',type=Path);p.add_argument('--limit',type=int,default=1000)
    p=sub.add_parser('leak-log',help='Импорт контрольного имени из локального журнала BIND 9');p.add_argument('zone');p.add_argument('--nonce',required=True);p.add_argument('--log',type=Path,required=True);p.add_argument('--allowed',action='append',default=[])
    p=sub.add_parser('ddr-verify',help='Проверка TLS имени и IP SAN исходного DNS без смены настроек');p.add_argument('--resolver',required=True);p.add_argument('--target',required=True);p.add_argument('--port',type=int,default=853);p.add_argument('--alpn',choices=('dot','h2','doq'),default='dot');p.add_argument('--query',help='Явный A-запрос по проверенному DoT/DoH/DoQ');p.add_argument('--path',help='Явный POST-путь для h2, например /dns-query');p.add_argument('--config',type=Path)
    p=sub.add_parser('doctor',help='Локальная проверка зависимостей и конфигурации без сетевых запросов');p.add_argument('--config',type=Path)
    p=sub.add_parser('overview',help='Общая сводка эксплуатации без сетевых запросов');p.add_argument('--config',type=Path)
    p=sub.add_parser('heartbeat',help='Передать heartbeat текущего агента; 0 циклов — непрерывно');p.add_argument('--cycles',type=int,default=1);p.add_argument('--interval',type=int,default=60);p.add_argument('--config',type=Path)
    p=sub.add_parser('agent-health',help='Свежесть heartbeat и отчётов');p.add_argument('--threshold',type=int,default=180);p.add_argument('--config',type=Path)
    p=sub.add_parser('db-maintain',help='Ротация проверенных резервных копий; 0 циклов — до Ctrl+C');p.add_argument('source',type=Path);p.add_argument('directory',type=Path);p.add_argument('--keep',type=int,default=7);p.add_argument('--every',type=int,default=86400);p.add_argument('--cycles',type=int,default=1)
    p=sub.add_parser('availability',help='Доля успешных наблюдений за 1/7/30 дней, не SLA по времени');p.add_argument('domain');p.add_argument('--agent',required=True);p.add_argument('--profile',required=True);p.add_argument('--days',type=int,choices=(1,7,30),default=1);p.add_argument('--minimum',type=int,default=75);p.add_argument('--interval',type=int);p.add_argument('--rules',type=Path);p.add_argument('--verify',action='store_true',help='Проверять содержимое до 10000 отчётов');p.add_argument('--config',type=Path)
    for action in ('incident-set','incident-history'):
        p=sub.add_parser(action,help='Локальное управление статусом события DNS');p.add_argument('id');p.add_argument('kind');p.add_argument('--config',type=Path)
        if action=='incident-set':p.add_argument('state',choices=('OPEN','ACK','CLOSED'));p.add_argument('--note',default='')
    for action in ('notification-status','notification-retry','telegram-status','telegram-retry'):
        p=sub.add_parser(action,help='Журнал и повтор доставки Webhook');p.add_argument('--config',type=Path)
    p=sub.add_parser('network-snapshot',help='Сохранить локальный снимок сети в новый файл');p.add_argument('output',type=Path)
    p=sub.add_parser('network-diff',help='Сравнить два локальных снимка сети');p.add_argument('before',type=Path);p.add_argument('after',type=Path)
    p=sub.add_parser('db-check',help='Проверка целостности SQLite без записи');p.add_argument('source',type=Path)
    for action in ('db-backup','db-restore'):
        p=sub.add_parser(action,help='Копирование SQLite в новый файл без перезаписи');p.add_argument('source',type=Path);p.add_argument('destination',type=Path)
    p=sub.add_parser('rules-check',help='Проверка локального отчёта по декларативным правилам');p.add_argument('report',type=Path);p.add_argument('rules',type=Path)
    sub.add_parser('local-network',help='Снимок локальных интерфейсов, системных DNS и маршрутов по умолчанию')
    p=sub.add_parser('catalog-audit',help='Проверка структуры каталога; опционально один DNS-запрос на включённый сервер');p.add_argument('--probe',action='store_true');p.add_argument('--config',type=Path)
    p=sub.add_parser('dnssec-chain',help='Положительная DNSSEC-цепочка от доверенного корневого DS');p.add_argument('name');p.add_argument('--type',default='A');p.add_argument('--root-ds',action='append');p.add_argument('--root-xml',type=Path);p.add_argument('--root-bundle',type=Path);p.add_argument('--bundle-sha256');p.add_argument('--root-sha256');p.add_argument('--root-cms',type=Path);p.add_argument('--root-ca',type=Path);p.add_argument('--root-ca-sha256');p.add_argument('--resolver',default='SYSTEM');p.add_argument('--transport',choices=('Auto','UDP','TCP','DoH','DoT'),default='Auto');p.add_argument('--config',type=Path);p.add_argument('--negative',action='store_true',help='Подписанное NODATA/NXDOMAIN, включая конечный ответ после CNAME/DNAME');p.add_argument('--parent',help='Явная родительская зона для отрицательного DS')
    p=sub.add_parser('ddr',help='Обнаружение непроверенных SVCB-кандидатов');p.add_argument('--resolver',default='SYSTEM');p.add_argument('--config',type=Path)
    p=sub.add_parser('leak-tcp',help='Локальный TCP-наблюдатель контрольного имени');p.add_argument('zone');p.add_argument('--nonce',required=True);p.add_argument('--port',type=int,default=5353);p.add_argument('--seconds',type=int,default=60)
    p=sub.add_parser('route-compare',help='Сравнение наблюдаемых маршрутов двух отчётов SQLite');p.add_argument('left');p.add_argument('right');p.add_argument('--config',type=Path)
    p=sub.add_parser('schedule',help='Планировщик DNS-задач, сохраняемых в SQLite');p.add_argument('tasks',type=Path);p.add_argument('--cycles',type=int,default=1,help='Число циклов каждой задачи; 0 — до Ctrl+C');p.add_argument('--parallel',type=int,choices=range(1,5),default=1,help='До 4 независимых задач одновременно');p.add_argument('--config',type=Path)
    p=sub.add_parser('router-relay',help='Поставить скопированный TSV роутера в очередь агента');p.add_argument('path',type=Path);p.add_argument('--domain',required=True);p.add_argument('--agent',required=True);p.add_argument('--profile',default='router-lite');p.add_argument('--id',required=True,help='UUID данного измерения; сохраняйте при повторе');p.add_argument('--collector',required=True);p.add_argument('--config',type=Path)
    p=sub.add_parser('router-import',help='Импорт TSV Router Lite в SQLite');p.add_argument('path',type=Path);p.add_argument('--domain',required=True);p.add_argument('--agent',required=True);p.add_argument('--profile',default='router-lite');p.add_argument('--config',type=Path)


def routes(left,right):
    from route_history import compare,index_routes
    if left['Summary']['Domain']!=right['Summary']['Domain']:raise ValueError('Нужен один домен')
    a,amb_a,bad_a,cut_a=index_routes(left);b,amb_b,bad_b,cut_b=index_routes(right)
    # Не считаем неоднозначную пару отсутствующей на одной стороне.
    excluded=set(amb_a)|set(amb_b)
    ak=set(a)-excluded;bk=set(b)-excluded
    result={'Routes':[{'IP':k[0],'Tool':k[1],**compare(a[k],b[k])} for k in sorted(ak&bk)],'OnlyLeft':[list(k) for k in sorted(ak-bk)],'OnlyRight':[list(k) for k in sorted(bk-ak)]}
    if excluded or bad_a or bad_b or cut_a or cut_b:
        result['Coverage']={'AmbiguousLeft':[list(k) for k in amb_a],'AmbiguousRight':[list(k) for k in amb_b],'IgnoredLeft':bad_a,'IgnoredRight':bad_b,'Truncated':cut_a or cut_b}
    return result


def main(a,engine):
    from tools_cli import config
    if a.action=='anchors-compare':
        from anchor_update import compare_candidates
        return compare_candidates(a.current,a.candidate,a.root_ca,a.root_ca_sha256,a.current_sha256,a.candidate_sha256)
    if a.action=='anchors-review':
        from anchor_update import review
        return review(a.path,a.root_ca,a.root_ca_sha256,a.bundle_sha256)
    if a.action=='anchors-stage':
        from anchor_update import stage
        return stage(a.output,a.root_ca,a.root_ca_sha256)
    if a.action=='db-export':
        from database_tools import export_history
        return export_history(a.source,a.destination,a.limit,a.agent,a.profile,a.domain,a.include_payload)
    if a.action=='db-audit':
        from database_tools import audit
        return audit(a.source,a.limit)
    if a.action=='db-maintain':
        from backup_policy import run
        return run(a.source,a.directory,a.keep,a.every,a.cycles,emit=lambda r:print(json.dumps(r,ensure_ascii=False),file=sys.stderr,flush=True))
    if a.action=='rules-check':
        import report_rules
        if a.report.stat().st_size>2_000_000:raise ValueError('Отчёт слишком большой')
        from strict_json import read_file
        return report_rules.evaluate(read_file(a.report,2_000_000),report_rules.load(a.rules))
    if a.action in ('db-check','db-backup','db-restore'):
        import database_tools as db
        return db.inspect(a.source) if a.action=='db-check' else db.backup(a.source,a.destination)
    if a.action in ('network-snapshot','network-diff'):
        import network_snapshot as ns
        return ns.capture(a.output) if a.action=='network-snapshot' else ns.compare(ns.load(a.before),ns.load(a.after))
    if a.action=='leak-log':
        from leak_log import read
        return read(a.log,a.zone,a.nonce,a.allowed)
    if a.action=='local-network':
        from local_network import inventory
        return inventory()
    if a.action=='leak-tcp':
        from leak_tcp import observe
        return observe(a.zone,a.nonce,port=a.port,seconds=a.seconds,ready=lambda name:print('Ожидается '+name,file=sys.stderr,flush=True))
    cfg=config(engine,a.config)
    if a.action=='ddr-verify':
        from ddr import verify_tls
        return verify_tls(cfg,a.resolver,a.target,a.port,a.alpn,query=a.query,path=a.path)
    if a.action=='doctor':
        from environment_doctor import inspect
        return inspect(engine,cfg)
    if a.action=='catalog-audit':
        from catalog_audit import audit
        return audit(cfg,engine,a.probe)
    if a.action=='dnssec-chain':
        from trust_chain import probe
        cms=bool(a.root_cms or a.root_ca or a.root_ca_sha256)
        if a.bundle_sha256 and not a.root_bundle:raise ValueError('SHA256 пакета требует --root-bundle')
        if sum(bool(x) for x in (a.root_ds,a.root_xml,a.root_bundle))!=1 or a.root_ds and (a.root_sha256 or cms):raise ValueError('Выберите только один источник корневых DS')
        if a.root_bundle:
            if a.root_sha256 or a.root_cms or not all((a.root_ca,a.root_ca_sha256)):raise ValueError('Пакет требует CA и доверенную SHA256 CA')
            from anchor_update import review
            anchors=review(a.root_bundle,a.root_ca,a.root_ca_sha256,a.bundle_sha256)['DS']
        elif a.root_xml:
            if cms:
                if a.root_sha256 or not all((a.root_cms,a.root_ca,a.root_ca_sha256)):raise ValueError('CMS требует подпись, CA и доверенную SHA256 CA')
                from root_anchors import load_cms
                anchors=load_cms(a.root_xml,a.root_cms,a.root_ca,a.root_ca_sha256)
            else:
                from root_anchors import load
                anchors=load(a.root_xml,a.root_sha256)
        else:anchors=a.root_ds
        return probe(cfg,engine,a.name,a.type,anchors,a.resolver,a.transport,negative=a.negative,parent=a.parent)
    if a.action=='ddr':
        from ddr import probe
        return probe(cfg,engine,a.resolver)
    if a.action=='heartbeat':
        from agent_health import run
        return run(cfg,a.cycles,a.interval,emit=lambda r:print(json.dumps(r,ensure_ascii=False),file=sys.stderr,flush=True))
    from observability import Store
    store=Store(cfg['Database'])
    if a.action=='overview':
        from operations_center import overview
        return overview(store)
    if a.action=='agent-health':
        from agent_health import inventory
        return inventory(store,a.threshold)
    if a.action=='availability':
        from availability import summarize
        from report_rules import load
        return summarize(store,a.agent,a.profile,a.domain,a.days,a.minimum,load(a.rules) if a.rules else None,a.interval,verify=getattr(a,'verify',False))
    if a.action in ('incident-set','incident-history'):
        import incident_center as ic
        return ic.change(store,a.id,a.kind,a.state,a.note) if a.action=='incident-set' else ic.history(store,a.id,a.kind)
    if a.action in ('telegram-status','telegram-retry'):
        import telegram_queue as tq
        return tq.status(store) if a.action=='telegram-status' else tq.deliver(store,cfg,force=True)
    if a.action in ('notification-status','notification-retry'):
        import notification_queue
        return notification_queue.status(store) if a.action=='notification-status' else notification_queue.deliver(store,cfg,force=True)
    if a.action=='route-compare':
        l,r=store.get(a.left),store.get(a.right)
        if not l or not r:raise ValueError('Отчёт не найден')
        return routes(l,r)
    if a.action=='router-relay':
        from router_relay import enqueue
        return enqueue(store,engine,a.path,a.domain,a.agent,a.profile,a.id,a.collector)
    if a.action=='router-import':
        from router_import import read
        report=read(a.path,a.domain,engine)
        return {'ID':store.put(report,a.agent,a.profile),'Summary':report['Summary']}
    from scheduler import load,run,execute_dns,exclusive
    import signal,threading
    stop=threading.Event()
    old=None
    if threading.current_thread() is threading.main_thread():old=signal.signal(signal.SIGTERM,lambda *_:stop.set())
    try:
        with exclusive(a.tasks):
            jobs=load(a.tasks,engine)
            emit=lambda r:print(json.dumps(r,ensure_ascii=False),file=sys.stderr,flush=True)
            if a.parallel>1:
                from parallel_schedule import run as parallel_run
                current={**cfg,'Workers':min(cfg['Workers'],max(1,32//a.parallel))}
                return parallel_run(jobs,lambda j:execute_dns(current,engine,j,store,stop),a.cycles,stop,emit,workers=a.parallel)
            return run(jobs,lambda j:execute_dns(cfg,engine,j,store,stop),a.cycles,stop,emit=emit)
    finally:
        if old is not None:signal.signal(signal.SIGTERM,old)
