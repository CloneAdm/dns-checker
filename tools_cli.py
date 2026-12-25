"""Изолированные инструменты: результаты не изменяют основной отчёт и историю."""
import argparse
import json
import sys
import sqlite3
from pathlib import Path


def config(engine, path=None, options=None):
    args=['--run','--no-save','--no-ping']
    if path: args+=['--config',str(path)]
    if options is not None:
        from runtime_paths import args_from_options
        args+=args_from_options(options)
    return engine.parse_args(args)[0]


def domains(raw, engine):
    from dashboard import update_value
    values=[]
    for value in raw:
        for item in value.split(','):
            tmp={}; update_value(tmp,'Domain',item,engine)
            if tmp['Domain'] not in values:values.append(tmp['Domain'])
    if not 1<=len(values)<=20:raise ValueError('От 1 до 20 различных доменов')
    return values


def batch(cfg, engine, names, stop=None):
    """Последовательные домены, параллельные DNS внутри каждого домена; без отправки данных."""
    import threading
    stop=stop or threading.Event(); names=domains(names,engine)
    servers=engine.select_resolvers(cfg); jobs=list(engine.jobs_for(cfg,servers))
    if not jobs or len(jobs)*len(names)>2400:raise ValueError('Пакет: от 1 до 2400 DNS-запросов; сократите список')
    results=[]
    for domain in names:
        if stop.is_set():break
        current={**cfg,'Domain':domain}
        import cancellation
        try:
            with cancellation.scope(stop):
                rows=engine.parallel(jobs,lambda r,k,t:engine.query(current,r,k,t),cfg['Workers'],lambda *args:None)
        except cancellation.Cancelled:break
        results.append({'Domain':domain,'Total':len(rows),'Successful':sum(q['Status']=='OK' for q in rows),'Queries':rows})
    return {'Domains':results,'Cancelled':stop.is_set(),'Note':'Только DNS. Без записи в историю, ICMP, агента и уведомлений.'}


def main(argv, engine):
    p=argparse.ArgumentParser(description='Дополнительная лаборатория DNS Checker')
    from runtime_paths import add_args
    add_args(p)
    sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('batch',help='Пакетная проверка DNS'); b.add_argument('domains',nargs='+'); b.add_argument('--config',type=Path)
    b.add_argument('--group',choices=engine.GROUPS); b.add_argument('--transport',choices=engine.TRANSPORTS)
    q=sub.add_parser("quic",help="DoQ и DNS over HTTP/3"); q.add_argument("name"); q.add_argument("--address",required=True); q.add_argument("--endpoint",required=True); q.add_argument("--transport",choices=("DoQ","H3"),default="DoQ"); q.add_argument("--type",default="A"); q.add_argument("--port",type=int); q.add_argument("--config",type=Path)
    ds=sub.add_parser("dnssec",help="Проверка RRset относительно доверенного DS"); ds.add_argument("name");ds.add_argument("--zone",required=True);ds.add_argument("--ds",required=True);ds.add_argument("--type",default="A");ds.add_argument("--resolver",default="SYSTEM");ds.add_argument("--transport",choices=("Auto","UDP","TCP","DoH","DoT"),default="Auto");ds.add_argument("--config",type=Path)
    mt=sub.add_parser("pmtu",help="Ограниченный поиск MTU IPv4/IPv6");mt.add_argument("address");mt.add_argument("--max-packet",type=int,default=1500);mt.add_argument("--config",type=Path)
    for action in ('leak-token','leak-probe','leak-observe','leak-assess'):
        lp=sub.add_parser(action,help='Контрольный запрос к собственной авторитетной зоне');lp.add_argument('zone')
        if action!='leak-token':lp.add_argument('--nonce',required=True)
        if action=='leak-observe':lp.add_argument('--listen',default='127.0.0.1');lp.add_argument('--port',type=int,default=5353);lp.add_argument('--seconds',type=int,default=60);lp.add_argument('--ns',help='Имя NS вне тестовой зоны; требуется для внешнего bind')
        if action=='leak-assess':lp.add_argument('--observations',type=Path,required=True);lp.add_argument('--allowed',action='append',default=[])
    pack=sub.add_parser("support-pack",help="Анонимный диагностический ZIP");pack.add_argument("report",type=Path);pack.add_argument("output",type=Path)
    ma=sub.add_parser("agent-matrix",help="Сравнение последних отчётов агентов");ma.add_argument("domain");ma.add_argument("--profile",default="default");ma.add_argument("--max-age",type=int,default=3600);ma.add_argument("--config",type=Path)
    import operations
    operations.add(sub)
    a=p.parse_args(argv)
    try:
        if a.action in operations.ACTIONS:
            result=operations.main(a,engine)
            print(json.dumps(result,ensure_ascii=False,indent=2));return 1 if (a.action=="db-audit" and result["Status"]!="OK") or (a.action=="ddr-verify" and result["Status"] not in ("TLS_VERIFIED","DNS_VERIFIED")) or (a.action=="dnssec-chain" and result["Status"] not in ("VALID","VALID_NODATA","VALID_NXDOMAIN")) or (a.action in ("schedule","heartbeat") and result["Errors"]) or (a.action=="rules-check" and result["Status"]!="PASS") else 0
        if a.action=='support-pack':
            from support_pack import create
            if a.report.stat().st_size>2_000_000:raise ValueError('Отчёт слишком большой')
            from strict_json import read_file
            result=create(a.output,read_file(a.report,2_000_000))
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0
        if a.action.startswith('leak-'):
            import leak_lab as leak
            if a.action=='leak-token':
                name=leak.challenge(a.zone);result={'Name':name,'Nonce':name.split('.')[0][6:]}
            elif a.action=='leak-probe':result=leak.probe(a.zone,a.nonce)
            elif a.action=='leak-observe':result=leak.observe(a.zone,a.nonce,a.listen,a.port,a.seconds,lambda n:print('Ожидается '+n,file=sys.stderr,flush=True),ns=a.ns)
            else:
                if a.observations.stat().st_size>1_000_000:raise ValueError('Файл наблюдений слишком большой')
                from strict_json import read_file
                result=leak.assess(a.zone,a.nonce,read_file(a.observations,1_000_000)['Observations'],a.allowed)
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0
        cfg=config(engine,a.config,a)
        if a.action=="quic":
            from secure_lab import quic_probe
            result=quic_probe(cfg,engine,a.name,a.type,a.address,a.endpoint,a.transport,a.port)
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0 if result["Status"]=="OK" else 1
        if a.action=="dnssec":
            from dnssec_lab import probe
            result=probe(cfg,engine,a.zone,a.ds,a.name,a.type,a.resolver,a.transport)
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0 if result["Status"]=="VALID" else 1
        if a.action=="pmtu":
            from path_mtu import search
            result=search(cfg,a.address,a.max_packet)
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0 if result.get("LowerBoundBytes") else 1
        if a.action=="agent-matrix":
            from agent_matrix import latest_matrix
            from observability import Store
            result=latest_matrix(Store(cfg["Database"]),domains([a.domain],engine)[0],a.profile,a.max_age)
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0
        if a.group:cfg['Group']=a.group;cfg['Server']=[]
        if a.transport:cfg['Transport']=a.transport
        result=batch(cfg,engine,a.domains)
        print(json.dumps(result,ensure_ascii=False,indent=2));return 0 if any(r['Successful'] for r in result['Domains']) else 1
    except (ValueError,OSError,TypeError,KeyError,sqlite3.Error) as exc:
        print('Ошибка: '+str(exc),file=sys.stderr);return 2
