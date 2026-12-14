"""Параметры и запуск отдельных лабораторных действий без основного сканирования."""
import json
import sys
import network_lab as lab


def add_args(p):
    group=p.add_argument_group('Лаборатория 6.5 — отдельные проверки')
    mode=group.add_mutually_exclusive_group()
    mode.add_argument('--records',help='Типы DNS через запятую, например MX,TXT,NS')
    mode.add_argument('--mtu-ip',help='IPv4 для теста DF/MTU')
    mode.add_argument('--loopback-lan',help='Локальный IPv4 сервиса для проверки NAT Loopback')
    mode.add_argument('--outbox-status',action='store_true',help='Очередь доставки агентов')
    mode.add_argument('--retry-outbox',action='store_true',help='Повторить до 10 ожидающих доставок текущего агента')
    group.add_argument('--record-name',help='Имя записи или IP для PTR')
    group.add_argument('--lab-resolver',help='IP DNS или SYSTEM; по умолчанию SYSTEM')
    group.add_argument('--lab-transport',choices=('Auto','UDP','TCP','DoH','DoT'))
    group.add_argument('--mtu-sizes',help='Размеры полезной нагрузки ICMP через запятую')
    group.add_argument('--loopback-wan',help='Публичный IPv4 того же сервиса')
    group.add_argument('--loopback-port',type=int,help='Порт TCP, одинаковый для LAN и WAN')


def apply(cfg,a):
    cfg['LabAction']=None
    for arg,action in [('records','records'),('mtu_ip','mtu'),('loopback_lan','loopback'),('outbox_status','outbox'),('retry_outbox','retry')]:
        if getattr(a,arg):cfg['LabAction']=action
    cfg.update(LabRecords=a.records,LabRecordName=a.record_name or cfg['Domain'],LabResolver=a.lab_resolver or cfg.get('LabResolver','SYSTEM'),LabTransport=a.lab_transport or cfg.get('LabTransport','Auto'),LabMTUIP=a.mtu_ip,LabMTUSizes=a.mtu_sizes or cfg.get('LabMTUSizes',list(lab.DEFAULT_SIZES)),LabLAN=a.loopback_lan,LabWAN=a.loopback_wan,LabPort=a.loopback_port)


def run(cfg,engine):
    import observability as obs
    try:
        action=cfg['LabAction']
        if action=='records':result=lab.records(cfg,engine,cfg['LabRecordName'],cfg['LabRecords'],cfg['LabResolver'],cfg['LabTransport'])
        elif action=='mtu':result=lab.mtu(cfg,cfg['LabMTUIP'],cfg['LabMTUSizes'])
        elif action=='loopback':result=lab.loopback(cfg,engine,cfg['LabLAN'],cfg['LabWAN'],cfg['LabPort'])
        elif action=='outbox':result=obs.Store(cfg['Database']).pending()
        else:
            if cfg['NoSave']:raise ValueError('Повтор доставки недоступен в режиме --no-save')
            result=obs.Store(cfg['Database']).deliver(cfg,force=True)
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return 1 if action=='retry' and any(r['Status']=='PENDING' for r in result['Attempts']) else 0
    except (ValueError,OSError,TypeError) as exc: print('Ошибка лаборатории: '+str(exc),file=sys.stderr);return 2
