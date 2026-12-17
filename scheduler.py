"""Последовательный планировщик DNS-задач без изменения сетевой конфигурации."""
import json
import threading
import time
from pathlib import Path


def load(path,engine):
    from cancellation import checkpoint
    checkpoint()
    path=Path(path)
    from strict_json import read_file
    data=read_file(path)
    return validate(data,engine)


def validate(data,engine):
    from cancellation import checkpoint
    checkpoint()
    from tools_cli import domains
    if not isinstance(data,list) or not 1<=len(data)<=20:raise ValueError('Нужно 1–20 задач')
    from observability import NAME
    jobs=[]; seen=set()
    for job in data:
        checkpoint()
        if not isinstance(job,dict) or set(job)-{'name','domain','interval','group','type','transport','icmp','http','ports','notify','collector'}:raise ValueError('Неизвестный параметр задачи')
        name=job.get('name',''); interval=job.get('interval',300)
        if not isinstance(name,str) or not NAME.fullmatch(name) or name in seen or type(interval) is not int or not 30<=interval<=86400:raise ValueError('Уникальное имя и интервал 30–86400 секунд')
        if not isinstance(job.get('domain'),str) or ',' in job['domain']:raise ValueError('Нужен один домен задачи')
        domain=domains([job['domain']],engine)
        if len(domain)!=1:raise ValueError('Один домен на задачу')
        group=job.get('group','Global'); kind=job.get('type','A'); transport=job.get('transport','Auto')
        if not all(isinstance(v,str) for v in (group,kind,transport)) or group not in engine.GROUPS or kind not in engine.TYPES or transport not in engine.TRANSPORTS:raise ValueError('Недопустимый режим задачи')
        from scheduled_probes import validate as validate_probes
        jobs.append(dict(name=name,domain=domain[0],interval=interval,group=group,type=kind,transport=transport,**validate_probes(job)));seen.add(name)
    checkpoint()
    return jobs


def save(path,jobs,engine):
    import tempfile
    from cancellation import checkpoint
    checkpoint()
    path=Path(path); jobs=validate(jobs,engine)
    checkpoint()
    path.parent.mkdir(parents=True,exist_ok=True)
    import os
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=path.parent,delete=False) as f:
            tmp=Path(f.name);json.dump(jobs,f,ensure_ascii=False,indent=2,allow_nan=False);f.write('\n');f.flush();os.fsync(f.fileno())
        checkpoint()
        tmp.replace(path)
    finally:
        if tmp is not None:tmp.unlink(missing_ok=True)
    return jobs


def validate_runtime_jobs(jobs):
    from cancellation import checkpoint
    from observability import NAME
    checkpoint()
    if not isinstance(jobs,(list,tuple)) or not 1<=len(jobs)<=20:
        raise ValueError('Нужно 1–20 задач')
    from scheduled_probes import validate as validate_probes
    names=set();plan=[]
    for job in jobs:
        checkpoint()
        if not isinstance(job,dict):raise ValueError('Некорректная задача')
        name=job.get('name');interval=job.get('interval')
        if not isinstance(name,str) or not NAME.fullmatch(name) or name in names or type(interval) is not int or not 30<=interval<=86400:
            raise ValueError('Уникальное имя и интервал 30–86400 секунд')
        plan.append({**job,**validate_probes(job)});names.add(name)
    checkpoint()
    return plan


def run(jobs,execute,cycles=1,stop=None,clock=time.monotonic,emit=lambda event:None):
    """Фиксированная задержка после окончания; нет параллельных циклов и догоняющих всплесков."""
    if type(cycles) is not int or not 0<=cycles<=10000:raise ValueError('Циклы: 0–10000')
    jobs=validate_runtime_jobs(jobs)
    from cancellation import current,scope,checkpoint
    stop=stop if stop is not None else current.get()
    if stop is None:stop=threading.Event()
    due=[clock()]*len(jobs); counts=[0]*len(jobs);errors=0
    while not stop.is_set():
        eligible=[i for i in range(len(jobs)) if cycles==0 or counts[i]<cycles]
        if not eligible:break
        i=min(eligible,key=lambda k:due[k]);delay=max(0,due[i]-clock())
        if stop.wait(delay) or stop.is_set():break
        job=jobs[i];counts[i]+=1
        try:
            with scope(stop):
                checkpoint()
                result=execute({**job,**({'ports':list(job['ports'])} if 'ports' in job else {})})
        except Exception as exc:
            import cancellation
            if isinstance(exc,cancellation.Cancelled):stop.set();break
            errors+=1;emit({'Task':job['name'],'Cycle':counts[i],'Status':'ERROR','Error':type(exc).__name__})
        else:emit({'Task':job['name'],'Cycle':counts[i],'Result':result})
        due[i]=clock()+job['interval']
    return {'Cycles':dict(zip((j['name'] for j in jobs),counts)),'Cancelled':stop.is_set(),'Errors':errors}


def execute_dns(cfg,engine,job,store,stop=None):
    from tools_cli import batch
    current={**cfg,'Group':job['group'],'Type':job['type'],'Transport':job['transport']}
    if job['group']!='Custom':current['Server']=[]
    result=batch(current,engine,[job['domain']],stop) if stop is not None else batch(current,engine,[job['domain']])
    if result.get('Cancelled') or not result['Domains']:
        import cancellation
        raise cancellation.Cancelled()
    result=result['Domains'][0];rows=result['Queries']
    report={'Summary':{'Domain':job['domain'],'Queries':len(rows),'Successful':result['Successful'],'UniqueIPs':len({ip for row in rows for ip in row['Records']}),'Version':engine.VERSION},'Queries':rows,'Network':{'Profile':job['name'],'Agent':cfg['AgentName'],'Interface':cfg['Interface']}}
    if job.get('icmp') or job.get('http') or job.get('ports'):
        from scheduled_probes import measure
        probes=measure(current,engine,job,rows,stop)
        report['Network']['ScheduledProbes']=probes
        if 'ICMP' in probes:report['UniqueIPs']=probes['ICMP']
        if 'TCP' in probes:report['Ports']=probes['TCP']
        if 'HTTP' in probes:report['Network']['HTTP']=probes['HTTP']
    if stop is not None and stop.is_set():
        import cancellation
        raise cancellation.Cancelled()
    from scheduled_delivery import persist
    ident,delivery=persist(store,cfg,job,report,stop)
    from cancellation import current as current_stop
    active_stop=stop if stop is not None else current_stop.get()
    if active_stop is None or not active_stop.is_set():store.prune(cfg['RetentionDays'])
    return {'ID':ident,'Successful':result['Successful'],'Queries':len(rows),'Delivery':delivery}


# Блокировка файла ОС снимается и при аварийном завершении процесса.
from contextlib import contextmanager

@contextmanager
def exclusive(path):
    lockpath=Path(path).resolve().with_suffix('.json.schedule.lock')
    lockpath.parent.mkdir(parents=True,exist_ok=True)
    with lockpath.open('a+b') as handle:
        handle.seek(0,2)
        if not handle.tell():handle.write(b'0');handle.flush()
        handle.seek(0)
        import os
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:raise ValueError('Это расписание уже выполняется другим процессом') from exc
        try:yield
        finally:
            handle.seek(0)
            if os.name=='nt':msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
            else:fcntl.flock(handle,fcntl.LOCK_UN)
