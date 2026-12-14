"""SQLite, метрики, сравнение профилей и доставка результатов агентов."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid
from urllib.parse import urlsplit
import httpx

MAX_REPORT=2_000_000
NAME=re.compile(r'[\w.-]{1,64}',re.UNICODE)


def validate_report(report):
    if not isinstance(report,dict) or not isinstance(report.get('Summary'),dict): raise ValueError('Нет сводки отчёта')
    s=report['Summary']
    if not isinstance(s.get('Domain'),str) or len(s['Domain'])>253: raise ValueError('Некорректный домен')
    for key in ('Queries','Successful','UniqueIPs'):
        if type(s.get(key)) is not int or not 0<=s[key]<=100000: raise ValueError('Некорректный счётчик '+key)
    if s['Successful']>s['Queries']: raise ValueError('Счётчики не согласованы')
    if not isinstance(report.get('Queries'),list) or len(report['Queries'])>10000: raise ValueError('Некорректный список запросов')
    for q in report['Queries']:
        if not isinstance(q,dict) or not isinstance(q.get('Records'),dict) or not all(isinstance(q.get(k),str) for k in ('DNS','Type','Transport','Status')): raise ValueError('Некорректная запись DNS')
        if type(q.get('ResolverPort',53)) is not int or not 1<=q.get('ResolverPort',53)<=65535: raise ValueError('Некорректный порт DNS')
    if 'Network' in report and not isinstance(report['Network'],dict): raise ValueError('Некорректный сетевой блок')
    raw=json.dumps(report,ensure_ascii=False,allow_nan=False)
    if len(raw.encode())>MAX_REPORT: raise ValueError('Отчёт слишком большой')
    return raw


class Store:
    def __init__(self,path):
        self.path=Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as c:
            c.execute('PRAGMA journal_mode=WAL')
            c.execute('CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, received TEXT NOT NULL, agent TEXT NOT NULL, profile TEXT NOT NULL, domain TEXT NOT NULL, queries INTEGER NOT NULL, successful INTEGER NOT NULL, ips INTEGER NOT NULL, payload TEXT NOT NULL)')
            c.execute('CREATE INDEX IF NOT EXISTS runs_lookup ON runs(agent,profile,domain,received DESC)')
    def connect(self):
        from contextlib import closing, contextmanager
        @contextmanager
        def session():
            with closing(sqlite3.connect(self.path,timeout=10)) as c:
                c.row_factory=sqlite3.Row
                with c: yield c
        return session()
    def put(self, report, agent='local', profile='default', run_id=None):
        if not all(isinstance(x,str) and NAME.fullmatch(x) for x in (agent,profile)): raise ValueError('Недопустимое имя агента или профиля')
        raw=validate_report(report); s=report['Summary']; run_id=str(uuid.UUID(run_id)) if run_id else str(uuid.uuid4())
        with self.connect() as c:
            old=c.execute('SELECT agent,profile,payload FROM runs WHERE id=?',(run_id,)).fetchone()
            if old and (old['agent'],old['profile'],old['payload'])!=(agent,profile,raw): raise ValueError('Идентификатор уже занят другим отчётом')
            c.execute('INSERT OR IGNORE INTO runs VALUES (?,?,?,?,?,?,?,?,?)',(run_id,dt.datetime.now(dt.timezone.utc).isoformat(),agent,profile,s['Domain'],s['Queries'],s['Successful'],s['UniqueIPs'],raw))
        return run_id
    def list(self,limit=100,agent=None,profile=None,domain=None):
        where=[]; vals=[]
        for key,val in [('agent',agent),('profile',profile),('domain',domain)]:
            if val is not None: where.append(key+'=?'); vals.append(val)
        sql='SELECT id,received,agent,profile,domain,queries,successful,ips FROM runs'+(' WHERE '+' AND '.join(where) if where else '')+' ORDER BY received DESC LIMIT ?'
        with self.connect() as c: return [dict(r) for r in c.execute(sql,(*vals,max(1,min(1000,int(limit)))))]
    def get(self,id):
        with self.connect() as c: row=c.execute('SELECT payload FROM runs WHERE id=?',(id,)).fetchone()
        return json.loads(row[0]) if row else None
    def latest(self,agent,profile,domain):
        rows=self.list(1,agent,profile,domain); return self.get(rows[0]['id']) if rows else None
    def prune(self,days):
        cutoff=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=days)).isoformat()
        with self.connect() as c: return c.execute('DELETE FROM runs WHERE received<?',(cutoff,)).rowcount
    def metrics(self):
        # Метки ограничены последним запуском: домены и IP не попадают в Prometheus.
        with self.connect() as c:
            count=c.execute('SELECT count(*) FROM runs').fetchone()[0]
            row=c.execute('SELECT queries,successful,ips,received FROM runs ORDER BY received DESC LIMIT 1').fetchone()
        values={'stored_runs':count,'last_queries':row[0] if row else 0,'last_successful':row[1] if row else 0,'last_unique_ips':row[2] if row else 0,'last_timestamp_seconds':dt.datetime.fromisoformat(row[3]).timestamp() if row else 0}
        out=''.join(f'# TYPE dns_checker_{k} gauge\ndns_checker_{k} {v}\n' for k,v in values.items())
        with self.connect() as c:
            rows=c.execute('SELECT agent,profile,queries,successful,ips,received FROM (SELECT *,row_number() OVER (PARTITION BY agent,profile ORDER BY received DESC) AS n FROM runs) WHERE n=1 ORDER BY received DESC LIMIT 100').fetchall()
        for metric,index in [('queries',2),('successful',3),('unique_ips',4),('timestamp_seconds',5)]:
            name='dns_checker_profile_'+metric; out+=f'# TYPE {name} gauge\n'
            for r in rows:
                # Имена ограничены регулярным выражением NAME, домены не публикуются.
                value=dt.datetime.fromisoformat(r[index]).timestamp() if index==5 else r[index]
                out+=f'{name}{{agent="{r[0]}",profile="{r[1]}"}} {value}\n'
        return out


def compare_reports(left,right):
    def keyed(r):
        return {(q['DNS'],q['Type'],q['Transport'],q.get('ResolverPort',53)):(q['Status'],sorted(q['Records'])) for q in r.get('Queries',[])}
    if left['Summary']['Domain']!=right['Summary']['Domain']: raise ValueError('Сравнивайте один и тот же домен')
    a,b=keyed(left),keyed(right)
    changes=[dict(Key=list(k),Before=a[k],After=b[k],ConfirmedIPChange=a[k][0] in ('OK','NXDOMAIN','NO_RECORDS') and b[k][0] in ('OK','NXDOMAIN','NO_RECORDS') and a[k][1]!=b[k][1]) for k in sorted(a.keys()&b.keys()) if a[k]!=b[k]]
    def measurements(r):
        n=r.get('Network',{}); return {k:n.get(k,[]) for k in ('PublicIPs','Routes','HTTP','ASN')}
    def latencies(r):
        return {(q['DNS'],q['Type'],q['Transport'],q.get('ResolverPort',53)):q.get('DNS_ms') for q in r['Queries'] if q['Status']=='OK' and isinstance(q.get('DNS_ms'),(int,float))}
    la,lb=latencies(left),latencies(right)
    return dict(Domain=left['Summary']['Domain'],Common=len(a.keys()&b.keys()),Changes=changes,OnlyLeft=[list(k) for k in sorted(a.keys()-b.keys())],OnlyRight=[list(k) for k in sorted(b.keys()-a.keys())],LatencyChanges=[dict(Key=list(k),Before_ms=la[k],After_ms=lb[k],Delta_ms=round(lb[k]-la[k],1)) for k in sorted(la.keys()&lb.keys())],NetworkBefore=measurements(left),NetworkAfter=measurements(right),Note='Сравнение наблюдений; не доказывает причинную роль VPN.')



def agent_send(cfg, report, run_id):
    url=cfg.get('CollectorURL'); token=os.environ.get('DNS_CHECKER_AGENT_TOKEN')
    if not url: return
    u=urlsplit(url)
    if not token or not u.hostname or u.username or u.password or u.query or u.fragment or not (u.scheme=='https' or (u.scheme=='http' and u.hostname in ('localhost','127.0.0.1','::1'))): raise ValueError('Нужен HTTPS (HTTP только loopback) и DNS_CHECKER_AGENT_TOKEN')
    with httpx.Client(timeout=cfg['NetworkTimeout'],trust_env=False,follow_redirects=False) as c:
        r=c.post(url.rstrip('/')+'/api/v1/ingest',headers={'Authorization':'Bearer '+token},json={'id':run_id,'agent':cfg['AgentName'],'profile':cfg['NetworkProfile'],'report':report}); r.raise_for_status()


def telegram(cfg,report,comparison):
    if not cfg.get('Telegram'): return False
    # Отправляем только подтверждённое изменение после предыдущего наблюдения.
    changes=[x for x in (comparison or {}).get('Changes',[]) if x.get('ConfirmedIPChange')]
    if not changes: return False
    token=os.environ.get('DNS_CHECKER_TELEGRAM_TOKEN'); chat=os.environ.get('DNS_CHECKER_TELEGRAM_CHAT_ID')
    if not token or not re.fullmatch(r'\d+:[A-Za-z0-9_-]+',token) or not chat: raise ValueError('Не заданы переменные Telegram')
    text=f"DNS Checker: {report['Summary']['Domain']}\nПрофиль: {cfg['NetworkProfile']}\nИзменений: {len(changes)}\n"+'\n'.join(f"{x['Key'][0]} {x['Key'][1]}: {x['Before']} → {x['After']}" for x in changes[:10])
    try:
        with httpx.Client(timeout=cfg['NetworkTimeout'],trust_env=False,follow_redirects=False) as c:
            r=c.post(f'https://api.telegram.org/bot{token}/sendMessage',json={'chat_id':chat,'text':text[:3800]})
            if r.status_code!=200 or not r.json().get('ok'): raise RuntimeError('Telegram не принял сообщение')
    except Exception: raise RuntimeError('Ошибка доставки Telegram (токен скрыт)') from None
    return True
