"""Heartbeat отдельно от измерений: присутствие агента не доказывает доступность сервисов."""
import datetime as dt
import math
import os
import threading
import time
from urllib.parse import quote
import httpx


def schema(c):
    c.execute('CREATE TABLE IF NOT EXISTS agent_heartbeat (agent TEXT PRIMARY KEY, received TEXT NOT NULL)')


def record(store,agent):
    from cancellation import checkpoint
    checkpoint()
    from observability import NAME
    if not isinstance(agent,str) or not NAME.fullmatch(agent):raise ValueError('Недопустимое имя агента')
    now=dt.datetime.now(dt.timezone.utc).isoformat()
    with store.connect() as c:
        c.execute('INSERT INTO agent_heartbeat VALUES(?,?) ON CONFLICT(agent) DO UPDATE SET received=excluded.received',(agent,now))
        checkpoint()
    return {'Agent':agent,'Received':now,'Status':'stored'}


def canonical_received(value):
    if not isinstance(value,str) or len(value)>64:return None
    try:
        stamp=dt.datetime.fromisoformat(value)
        if stamp.utcoffset()!=dt.timedelta(0) or stamp.isoformat()!=value:return None
        return stamp
    except (ValueError,TypeError,OverflowError):return None


def inventory(store,threshold=180,expected=(),now=None,*,connection=None):
    from cancellation import checkpoint
    checkpoint()
    if type(threshold) is not int or not 30<=threshold<=86400:raise ValueError('Порог свежести 30–86400 секунд')
    if now is None:now=dt.datetime.now(dt.timezone.utc)
    if not isinstance(now,dt.datetime) or now.tzinfo is None or now.utcoffset() is None:raise ValueError('Требуется время с часовым поясом')
    from observability import NAME
    from itertools import islice
    from contextlib import nullcontext
    if isinstance(expected,(str,bytes)):raise ValueError('Ожидается список агентов')
    try:
        sample=[]
        for item in islice(iter(expected),2001):
            checkpoint();sample.append(item)
    except TypeError as exc:raise ValueError('Ожидается список агентов') from exc
    configured={a for a in sample[:2000] if isinstance(a,str) and NAME.fullmatch(a)}
    invalid_expected=sum(not isinstance(a,str) or not NAME.fullmatch(a) for a in sample[:2000])
    with (store.connect() if connection is None else nullcontext(connection)) as c:
        if connection is None:c.execute('BEGIN')
        reports=dict(c.execute('SELECT agent,max(received) FROM runs GROUP BY agent ORDER BY max(received) DESC,agent LIMIT 200'))
        heartbeats=dict(c.execute('SELECT agent,received FROM agent_heartbeat ORDER BY received DESC,agent LIMIT 200'))
        report_total=c.execute('SELECT count(DISTINCT agent) FROM runs').fetchone()[0]
        heartbeat_total=c.execute('SELECT count(*) FROM agent_heartbeat').fetchone()[0]
        wanted=sorted(configured)[:400]
        if wanted:
            marks=','.join('?' for _ in wanted)
            reports.update(c.execute('SELECT agent,max(received) FROM runs WHERE agent IN ('+marks+') GROUP BY agent',wanted))
            heartbeats.update(c.execute('SELECT agent,received FROM agent_heartbeat WHERE agent IN ('+marks+')',wanted))
    def timestamp(value):
        stamp=canonical_received(value)
        if stamp is None:return None,None
        elapsed=(now-stamp).total_seconds()
        return stamp.isoformat(),elapsed if elapsed>=0 else None
    # Сначала известные оператору агенты, затем остальные наблюдения.
    sampled=set(reports)|set(heartbeats)
    invalid={a for a in sampled if not isinstance(a,str) or not NAME.fullmatch(a)}
    discovered=sampled-configured-invalid
    agents=sorted(configured)[:400]
    agents+=sorted(discovered)[:400-len(agents)]
    rows=[];invalid_timestamps=0;future_timestamps=0
    for agent in sorted(agents):
        checkpoint()
        h,a=timestamp(heartbeats.get(agent));r,b=timestamp(reports.get(agent))
        invalid_timestamps+=int(agent in heartbeats and h is None)+int(agent in reports and r is None)
        future_timestamps+=int(h is not None and a is None)+int(r is not None and b is None)
        rows.append({'Agent':agent,'HeartbeatUTC':h,'LastReportUTC':r,'HeartbeatAgeSeconds':round(a,1) if a is not None else None,'ReportAgeSeconds':round(b,1) if b is not None else None,'HeartbeatStatus':'UNKNOWN' if a is None else 'FRESH' if a<=threshold else 'STALE','ReportStatus':'UNKNOWN' if b is None else 'FRESH' if b<=threshold else 'STALE'})
    checkpoint()
    return {'ThresholdSeconds':threshold,'Agents':rows,'InvalidSampledAgents':len(invalid),'InvalidExpectedAgents':invalid_expected,'InvalidTimestamps':invalid_timestamps,'FutureTimestamps':future_timestamps,'Truncated':len(sample)>2000 or len(configured|discovered)>len(agents) or report_total>len(reports) or heartbeat_total>len(heartbeats),'Note':'Свежесть по времени получения; STALE не доказывает отключение устройства.'}


def send(cfg,client_factory=httpx.Client):
    from cancellation import checkpoint,Cancelled
    checkpoint()
    from observability import collector_address,NAME
    agent=cfg['AgentName'];token=os.environ.get('DNS_CHECKER_AGENT_TOKEN','');url=collector_address(cfg['CollectorURL'])
    if not token or not isinstance(agent,str) or not NAME.fullmatch(agent):raise ValueError('Нужны токен и имя агента')
    timeout=cfg['NetworkTimeout']
    if type(timeout) not in (int,float) or not 0<timeout<=30 or not math.isfinite(timeout):raise ValueError('Некорректный сетевой тайм-аут heartbeat')
    deadline=time.monotonic()+min(90,max(1,timeout*3))
    def remaining():
        checkpoint()
        left=deadline-time.monotonic()
        if left<=0:raise ValueError('Превышен бюджет heartbeat')
        return left
    try:
        with client_factory(timeout=timeout,trust_env=False,follow_redirects=False) as client:
            from strict_json import loads
            remaining()
            with client.stream('POST',url+'/api/v1/heartbeat/'+quote(agent,safe=''),headers={'Authorization':'Bearer '+token,'Accept-Encoding':'identity'}) as response:
                response.raise_for_status()
                checkpoint()
                if time.monotonic()>=deadline:raise ValueError('Превышен бюджет heartbeat')
                if response.status_code!=200:raise ValueError('Heartbeat требует HTTP 200')
                if response.headers.get('content-encoding','identity').lower()!='identity':raise ValueError('Неожиданное сжатие heartbeat')
                raw=bytearray()
                for chunk in response.iter_bytes(chunk_size=4096):
                    checkpoint()
                    raw.extend(chunk)
                    if len(raw)>16384 or time.monotonic()>=deadline:raise ValueError('Превышен бюджет heartbeat')
                if time.monotonic()>=deadline:raise ValueError('Превышен бюджет heartbeat')
                checkpoint()
                result=loads(raw.decode('utf-8-sig'))
        remaining()
        if not isinstance(result,dict) or result.get('Agent')!=agent or result.get('Status')!='stored':raise ValueError('Не подтверждён heartbeat')
        if 'Received' in result:
            if canonical_received(result['Received']) is None:raise ValueError('Некорректное UTC время heartbeat')
        remaining()
    except Cancelled:raise
    except Exception as exc:return {'Status':'ERROR','Error':type(exc).__name__}
    checkpoint()
    return {'Status':'OK','Agent':agent,'Received':result.get('Received')}


def run(cfg,cycles=1,interval=60,stop=None,emit=lambda _:None):
    if type(cycles) is not int or not 0<=cycles<=10000 or type(interval) is not int or not 30<=interval<=86400:raise ValueError('Циклы 0–10000; интервал 30–86400 секунд')
    from cancellation import current,scope,Cancelled
    if stop is None:stop=current.get()
    if stop is None:stop=threading.Event()
    count=errors=0;last=None
    while not stop.is_set() and (not cycles or count<cycles):
        try:
            with scope(stop):
                candidate=send(cfg)
                from cancellation import checkpoint
                checkpoint()
                last=candidate
        except Cancelled:
            if stop.is_set():break
            raise
        count+=1;errors+=last['Status']!='OK';emit(last)
        if cycles and count>=cycles:break
        stop.wait(interval)
    return {'Completed':count,'Errors':errors,'Last':last}
