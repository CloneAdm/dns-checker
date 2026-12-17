"""SQLite, метрики, сравнение профилей и доставка результатов агентов."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid
import time
from urllib.parse import urlsplit
import httpx

MAX_REPORT=2_000_000
NAME=re.compile(r'[\w.-]{1,64}',re.UNICODE)


def validate_report(report):
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(report,dict) or not isinstance(report.get('Summary'),dict): raise ValueError('Нет сводки отчёта')
    s=report['Summary']
    if not isinstance(s.get('Domain'),str) or not s['Domain'] or len(s['Domain'])>253 or any(not c.isprintable() or c.isspace() for c in s['Domain']): raise ValueError('Некорректный домен')
    for key in ('Queries','Successful','UniqueIPs'):
        if type(s.get(key)) is not int or not 0<=s[key]<=100000: raise ValueError('Некорректный счётчик '+key)
    if s['Successful']>s['Queries']: raise ValueError('Счётчики не согласованы')
    if not isinstance(report.get('Queries'),list) or len(report['Queries'])>10000: raise ValueError('Некорректный список запросов')
    for q in report['Queries']:
        checkpoint()
        if not isinstance(q,dict) or not isinstance(q.get('Records'),dict) or not all(isinstance(q.get(k),str) for k in ('DNS','Type','Transport','Status')): raise ValueError('Некорректная запись DNS')
        if type(q.get('ResolverPort',53)) is not int or not 1<=q.get('ResolverPort',53)<=65535: raise ValueError('Некорректный порт DNS')
    if 'Network' in report and not isinstance(report['Network'],dict): raise ValueError('Некорректный сетевой блок')
    # Не допускаем скрытого преобразования ключей в строки.
    stack=[(report,0)];nodes=0
    while stack:
        obj,depth=stack.pop();nodes+=1
        if nodes%256==0:checkpoint()
        if depth>24 or nodes+len(stack)>250000:raise ValueError('Слишком сложный JSON')
        if isinstance(obj,dict):
            if any(not isinstance(k,str) for k in obj):raise ValueError('Ключи отчёта должны быть строками: недопустимый ключ JSON')
            if nodes+len(stack)+len(obj)>250000:raise ValueError('Слишком сложный JSON')
            stack.extend((v,depth+1) for v in obj.values())
        elif isinstance(obj,(list,tuple)):
            if nodes+len(stack)+len(obj)>250000:raise ValueError('Слишком сложный JSON')
            stack.extend((v,depth+1) for v in obj)
    checkpoint()
    try:
        raw=json.dumps(report,ensure_ascii=False,allow_nan=False)
        if len(raw.encode('utf-8'))>MAX_REPORT:raise ValueError('Отчёт слишком большой')
    except (UnicodeError,TypeError,OverflowError,RecursionError) as exc:
        raise ValueError('Некорректное представление JSON отчёта') from exc
    # Записанный локально JSON должен читаться тем же строгим декодером истории.
    from strict_json import loads
    loads(raw)
    return raw


def decode_indexed_report(row):
    from strict_json import loads
    if row[0] is None:raise ValueError('Повреждённый или слишком большой отчёт')
    result=loads(row[0]);validate_report(result)
    summary=result['Summary']
    if (summary['Domain'],summary['Queries'],summary['Successful'],summary['UniqueIPs'])!=tuple(row)[1:]:
        raise ValueError('Индекс и отчёт не согласованы')
    return result


class Store:
    def __init__(self,path):
        self.path=Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as c:
            c.execute('PRAGMA journal_mode=WAL')
            c.execute('CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, received TEXT NOT NULL, agent TEXT NOT NULL, profile TEXT NOT NULL, domain TEXT NOT NULL, queries INTEGER NOT NULL, successful INTEGER NOT NULL, ips INTEGER NOT NULL, payload TEXT NOT NULL)')
            c.execute('CREATE INDEX IF NOT EXISTS runs_lookup ON runs(agent,profile,domain,received DESC)')
            c.execute('CREATE INDEX IF NOT EXISTS runs_time ON runs(received DESC,id DESC)')
            c.execute('CREATE TABLE IF NOT EXISTS incidents (run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, kind TEXT NOT NULL, received TEXT NOT NULL, agent TEXT NOT NULL, profile TEXT NOT NULL, domain TEXT NOT NULL, detail TEXT NOT NULL, PRIMARY KEY(run_id,kind))')
            c.execute('CREATE INDEX IF NOT EXISTS incidents_time ON incidents(received DESC)')
            # Очередь хранит только идентификатор, адрес назначения и служебные поля.
            # Отчёт лежит в runs, токен берётся из окружения во время доставки.
            c.execute('CREATE TABLE IF NOT EXISTS outbox (id TEXT PRIMARY KEY REFERENCES runs(id), collector TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_try REAL NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT \"\")')
            c.execute("CREATE TABLE IF NOT EXISTS notifications (id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE, target TEXT NOT NULL, body TEXT NOT NULL, created REAL NOT NULL, next_try REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'PENDING', last_error TEXT NOT NULL DEFAULT '')")
            c.execute("CREATE TABLE IF NOT EXISTS telegram_outbox (id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE, target TEXT NOT NULL, body TEXT NOT NULL, created REAL NOT NULL, next_try REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'PENDING', last_error TEXT NOT NULL DEFAULT '')")
            from incident_center import schema
            schema(c)
            from agent_health import schema as heartbeat_schema
            heartbeat_schema(c)
    def connect(self):
        from contextlib import closing, contextmanager
        @contextmanager
        def session():
            with closing(sqlite3.connect(self.path,timeout=10)) as c:
                c.row_factory=sqlite3.Row; c.execute('PRAGMA trusted_schema=OFF'); c.execute('PRAGMA foreign_keys=ON')
                with c: yield c
        return session()
    def put(self, report, agent='local', profile='default', run_id=None, collector=None, notification=None, telegram_notice=None):
        from cancellation import checkpoint
        checkpoint()
        if not all(isinstance(x,str) and NAME.fullmatch(x) for x in (agent,profile)): raise ValueError('Недопустимое имя агента или профиля')
        if collector: collector=collector_address(collector)
        raw=validate_report(report); s=report['Summary']; run_id=str(uuid.UUID(run_id)) if run_id else str(uuid.uuid4())
        with self.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            old=c.execute('SELECT agent,profile,CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END AS payload,domain,queries,successful,ips FROM runs WHERE id=?',(MAX_REPORT,run_id)).fetchone()
            # Объекты JSON не зависят от порядка ключей. Списки и числовые типы сохраняются.
            if old:
                try:previous_payload=decode_indexed_report(tuple(old[k] for k in ('payload','domain','queries','successful','ips')))
                except (ValueError,TypeError,OverflowError,RecursionError) as exc:raise ValueError('UUID занят повреждённым отчётом; требуется аудит') from exc
                if (old['agent'],old['profile'])!=(agent,profile) or json.dumps(previous_payload,sort_keys=True,ensure_ascii=False)!=json.dumps(report,sort_keys=True,ensure_ascii=False):
                    raise ValueError('Идентификатор уже занят другим отчётом')
            if not old:
                received=dt.datetime.now(dt.timezone.utc).isoformat()
                prior=c.execute('SELECT CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END,domain,queries,successful,ips FROM runs WHERE agent=? AND profile=? AND domain=? ORDER BY received DESC,id DESC LIMIT 1',(MAX_REPORT,agent,profile,s['Domain'])).fetchone()
                c.execute('INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?)',(run_id,received,agent,profile,s['Domain'],s['Queries'],s['Successful'],s['UniqueIPs'],raw))
                from incidents import insert
                previous=None
                if prior:
                    try:
                        previous=decode_indexed_report(prior)
                    except (ValueError,TypeError,KeyError,OverflowError,RecursionError):previous=None
                insert(c,run_id,received,agent,profile,s['Domain'],previous,report)
            if collector:
                queued=c.execute('SELECT collector FROM outbox WHERE id=?',(run_id,)).fetchone()
                if queued and queued[0]!=collector:raise ValueError('UUID уже связан с другим коллектором')
                c.execute('INSERT OR IGNORE INTO outbox(id,collector) VALUES (?,?)',(run_id,collector))
            if notification and not old:
                from notification_queue import insert
                insert(c,run_id,notification)
            if telegram_notice and not old:
                from telegram_queue import insert as insert_telegram
                insert_telegram(c,run_id,telegram_notice)
            checkpoint()
        return run_id
    def list(self,limit=100,agent=None,profile=None,domain=None):
        where=[]; vals=[]
        for key,val in [('agent',agent),('profile',profile),('domain',domain)]:
            if val is not None: where.append(key+'=?'); vals.append(val)
        sql='SELECT id,received,agent,profile,domain,queries,successful,ips FROM runs'+(' WHERE '+' AND '.join(where) if where else '')+' ORDER BY received DESC,id DESC LIMIT ?'
        with self.connect() as c: return [dict(r) for r in c.execute(sql,(*vals,max(1,min(1000,int(limit)))))]
    @staticmethod
    def history_cursor(received,ident):
        if not isinstance(received,str) or len(received)>64 or not isinstance(ident,str):raise ValueError('Некорректный курсор истории')
        try:
            stamp=dt.datetime.fromisoformat(received)
            if stamp.utcoffset()!=dt.timedelta(0) or stamp.isoformat()!=received or str(uuid.UUID(ident))!=ident:raise ValueError('Некорректный курсор истории')
        except (ValueError,TypeError,OverflowError) as exc:raise ValueError('Некорректный курсор истории') from exc
        return received,ident

    def history_page(self,limit=100,agent=None,profile=None,domain=None,before_received=None,before_id=None,*,strict_filters=True):
        """Ключевая пагинация без OFFSET; не держит транзакцию между страницами."""
        from cancellation import checkpoint
        checkpoint()
        if type(limit) is not int or not 1<=limit<=1000:raise ValueError('Размер страницы 1–1000')
        if (before_received is None)!=(before_id is None):raise ValueError('Курсор требует время и UUID')
        where=[];params=[]
        for key,val in (('agent',agent),('profile',profile),('domain',domain)):
            if val is None:continue
            if not isinstance(val,str) or not val or len(val)>(253 if key=='domain' else 64) or any(not c.isprintable() for c in val):raise ValueError('Некорректный фильтр истории')
            if strict_filters and (any(c.isspace() for c in val) or key!='domain' and not NAME.fullmatch(val)):raise ValueError('Некорректный фильтр истории')
            where.append(key+'=?');params.append(val)
        if before_id is not None:
            received,ident=self.history_cursor(before_received,before_id)
            where.append('(received<? OR (received=? AND id<?))');params.extend((received,received,ident))
        sql='SELECT id,received,agent,profile,domain,queries,successful,ips FROM runs'+(' WHERE '+' AND '.join(where) if where else '')+' ORDER BY received DESC,id DESC LIMIT ?'
        with self.connect() as c:rows=[dict(r) for r in c.execute(sql,(*params,limit+1))]
        checkpoint()
        has_more=len(rows)>limit;rows=rows[:limit];cursor=None
        if has_more:
            try:
                received,ident=self.history_cursor(rows[-1]['received'],rows[-1]['id'])
                cursor={'before_received':received,'before_id':ident}
            except ValueError:pass
        return {'Rows':rows,'HasMore':has_more,'NextCursor':cursor,'CursorInvalid':has_more and cursor is None}

    def incidents(self,limit=100,agent=None,profile=None,domain=None):
        where=[]; vals=[]
        for key,val in [('agent',agent),('profile',profile),('domain',domain)]:
            if val is not None:where.append(key+'=?');vals.append(val)
        sql="SELECT incidents.*, COALESCE((SELECT state FROM incident_actions a WHERE a.run_id=incidents.run_id AND a.kind=incidents.kind ORDER BY seq DESC LIMIT 1),'OPEN') AS state FROM incidents"+(' WHERE '+' AND '.join(where) if where else '')+' ORDER BY received DESC,kind LIMIT ?'
        with self.connect() as c:
            return [{**dict(r),'detail':json.loads(r['detail'])} for r in c.execute(sql,(*vals,max(1,min(1000,int(limit)))))]

    def get(self,id):
        from cancellation import checkpoint
        checkpoint()
        with self.connect() as c: row=c.execute('SELECT CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END,domain,queries,successful,ips FROM runs WHERE id=?',(MAX_REPORT,id)).fetchone()
        if row is None:return None
        return decode_indexed_report(row)
    def latest(self,agent,profile,domain):
        from cancellation import checkpoint
        checkpoint()
        # Один снимок: prune между list и get не может потерять выбранный отчёт.
        with self.connect() as c:
            row=c.execute('SELECT CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END,domain,queries,successful,ips FROM runs WHERE agent=? AND profile=? AND domain=? ORDER BY received DESC,id DESC LIMIT 1',(MAX_REPORT,agent,profile,domain)).fetchone()
        if row is None:return None
        return decode_indexed_report(row)
    def prune(self,days):
        if type(days) is not int or not 1<=days<=3650:raise ValueError('Срок хранения 1–3650 дней')
        cutoff=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=days)).isoformat()
        with self.connect() as c: return c.execute("DELETE FROM runs WHERE received<? AND id NOT IN (SELECT id FROM outbox) AND id NOT IN (SELECT id FROM notifications WHERE state='PENDING') AND id NOT IN (SELECT id FROM telegram_outbox WHERE state='PENDING')",(cutoff,)).rowcount
    def pending(self):
        """Метаданные очереди без содержимого отчётов и токенов."""
        with self.connect() as c:
            count=c.execute('SELECT count(*) FROM outbox').fetchone()[0]
            rows=c.execute('SELECT o.id,r.agent,r.profile,r.domain,o.collector,o.attempts,o.next_try,o.last_error FROM outbox o JOIN runs r USING(id) ORDER BY r.received LIMIT 100').fetchall()
        return {'Pending':count,'Entries':[dict(r) for r in rows]}

    def deliver(self,cfg,force=False,stop=None):
        """Повторы только для исходного адреса и агента. UUID сохраняется.

        Сбой после принятия сервером безопасен: повтор того же UUID идемпотентен.
        В параллельных процессах lease предотвращает обычное дублирование попыток.
        """
        from cancellation import current,scope,checkpoint,Cancelled
        from queue_guard import valid_metadata,MAX_ATTEMPTS,retry_delay
        if type(force) is not bool:raise ValueError('force: требуется bool')
        if stop is None:stop=current.get()
        if stop is not None and stop.is_set():return {'Attempts':[],'Pending':self.pending()['Pending']}
        url=collector_address(cfg.get('CollectorURL',''))
        if not os.environ.get('DNS_CHECKER_AGENT_TOKEN'):raise ValueError('Задайте DNS_CHECKER_AGENT_TOKEN для текущего коллектора')
        now=time.time(); limit=10 if force else 3; results=[]
        with self.connect() as c:
            ids=[r[0] for r in c.execute('SELECT o.id FROM outbox o JOIN runs r USING(id) WHERE o.collector=? AND r.agent=? AND o.next_try<=? AND NOT (o.last_error=\'IN_FLIGHT\' AND o.next_try>?) ORDER BY r.received, o.id LIMIT ?', (url,cfg['AgentName'],now if not force else now+3600,now,limit))]
        for id in ids:
            if stop is not None and stop.is_set():break
            with self.connect() as c:
                c.execute('BEGIN IMMEDIATE')
                row=c.execute('SELECT o.*,r.profile,r.domain,r.queries,r.successful,r.ips,CASE WHEN length(CAST(r.payload AS BLOB))<=? THEN r.payload ELSE NULL END AS payload FROM outbox o JOIN runs r USING(id) WHERE o.id=? AND o.collector=? AND r.agent=?',(MAX_REPORT,id,url,cfg['AgentName'])).fetchone()
                if not row:continue
                if not valid_metadata(row) or row['attempts']>=MAX_ATTEMPTS:
                    results.append({'ID':id,'Status':'INVALID'});continue
                if row['next_try']>time.time()+(3600 if force else 0):continue
                # Активная аренда предотвращает повтор другим процессом до её истечения.
                if row['last_error']=='IN_FLIGHT' and row['next_try']>time.time():continue
                c.execute('UPDATE outbox SET attempts=attempts+1,next_try=?,last_error=? WHERE id=?',(time.time()+120,'IN_FLIGHT',id))
            sent=False
            try:
                with scope(stop):
                    payload=decode_indexed_report(tuple(row[k] for k in ('payload','domain','queries','successful','ips')))
                    checkpoint()
                    sent=True
                    agent_send({**cfg,'CollectorURL':url,'NetworkProfile':row['profile']},payload,id,require_ack=True)
            except Cancelled:
                with self.connect() as c:
                    if not sent:
                        changed=c.execute("UPDATE outbox SET attempts=?,next_try=?,last_error=? WHERE id=? AND attempts=? AND last_error='IN_FLIGHT'",(row['attempts'],row['next_try'],row['last_error'],id,row['attempts']+1)).rowcount
                    else:
                        changed=c.execute("UPDATE outbox SET next_try=?,last_error='Cancelled' WHERE id=? AND attempts=? AND last_error='IN_FLIGHT'",(time.time()+retry_delay(row['attempts']),id,row['attempts']+1)).rowcount
                results.append({'ID':id,'Status':'PENDING' if changed else 'SUPERSEDED'});break
            except Exception as exc:
                delay=retry_delay(row['attempts']); error=type(exc).__name__
                with self.connect() as c:
                    changed=c.execute('UPDATE outbox SET next_try=?,last_error=? WHERE id=? AND attempts=? AND last_error=?',(time.time()+delay,error,id,row['attempts']+1,'IN_FLIGHT')).rowcount
                results.append({'ID':id,'Status':'PENDING' if changed else 'SUPERSEDED','Error':error})
            else:
                with self.connect() as c:
                    changed=c.execute('DELETE FROM outbox WHERE id=? AND attempts=? AND last_error=?',(id,row['attempts']+1,'IN_FLIGHT')).rowcount
                results.append({'ID':id,'Status':'DELIVERED' if changed else 'SUPERSEDED'})
        return {'Attempts':results,'Pending':self.pending()['Pending']}

    def metrics(self):
        # Метки ограничены последним запуском: домены и IP не попадают в Prometheus.
        def valid_counts(values):
            return all(type(v) is int and 0<=v<=100000 for v in values) and values[1]<=values[0]
        def timestamp(value):
            if value is None:return 0
            try:
                parsed=dt.datetime.fromisoformat(value)
                if parsed.utcoffset() is None:return 'NaN'
                return parsed.timestamp()
            except (ValueError,TypeError,OverflowError,OSError):return 'NaN'
        with self.connect() as c:
            c.execute('BEGIN')
            count=c.execute('SELECT count(*) FROM runs').fetchone()[0]
            pending=c.execute('SELECT count(*) FROM outbox').fetchone()[0]
            oldest=c.execute('SELECT min(r.received) FROM outbox o JOIN runs r USING(id)').fetchone()[0]
            row=c.execute('SELECT queries,successful,ips,received FROM runs ORDER BY received DESC LIMIT 1').fetchone()
            webhook_pending=c.execute("SELECT count(*) FROM notifications WHERE state='PENDING'").fetchone()[0]
            telegram_pending=c.execute("SELECT count(*) FROM telegram_outbox WHERE state='PENDING'").fetchone()[0]
            heartbeat_count=c.execute('SELECT count(*) FROM agent_heartbeat').fetchone()[0]
            rows=c.execute('SELECT agent,profile,queries,successful,ips,received FROM (SELECT *,row_number() OVER (PARTITION BY agent,profile ORDER BY received DESC,id DESC) AS n FROM runs) WHERE n=1 ORDER BY received DESC,id DESC LIMIT 100').fetchall()
        latest_counts=tuple(row)[:3] if row else (0,0,0)
        if not valid_counts(latest_counts):latest_counts=('NaN',)*3
        values={'webhook_pending':webhook_pending,'telegram_pending':telegram_pending,'agents_heartbeat_seen':heartbeat_count,'stored_runs':count,'outbox_pending':pending,'outbox_oldest_timestamp_seconds':timestamp(oldest),'last_queries':latest_counts[0],'last_successful':latest_counts[1],'last_unique_ips':latest_counts[2],'last_timestamp_seconds':timestamp(row[3]) if row else 0}
        out=''.join(f'# TYPE dns_checker_{k} gauge\ndns_checker_{k} {v}\n' for k,v in values.items())
        for metric,index in [('queries',2),('successful',3),('unique_ips',4),('timestamp_seconds',5)]:
            name='dns_checker_profile_'+metric; out+=f'# TYPE {name} gauge\n'
            for r in rows:
                # SQLite может содержать повреждённые имена после внешнего редактирования.
                if not all(isinstance(v,str) and NAME.fullmatch(v) for v in (r[0],r[1])):continue
                value=timestamp(r[index]) if index==5 else r[index] if valid_counts(tuple(r)[2:5]) else 'NaN'
                out+=f'{name}{{agent="{r[0]}",profile="{r[1]}"}} {value}\n'
        return out


def measurement_key(q):
    import ipaddress
    resolver=q['DNS'] if q['DNS']=='SYSTEM' else str(ipaddress.ip_address(q['DNS']))
    return resolver,q['Type'],q['Transport'],q.get('ResolverPort',53)


def measurement_addresses(q):
    import ipaddress
    addresses=[ipaddress.ip_address(ip) for ip in q['Records']]
    result=sorted({str(ip) for ip in addresses})
    if q['Type'] not in ('A','AAAA') or len(result)!=len(addresses) or any(ip.version!=(4 if q['Type']=='A' else 6) for ip in addresses) or bool(addresses)!=(q['Status']=='OK'):
        raise ValueError('Неоднозначные или некорректные адреса отчёта')
    return result


def compare_reports(left,right):
    """Compare canonical measurements with explicit evidence coverage."""
    from cancellation import checkpoint
    from answer_groups import canonical_signature,DETERMINATE
    import math
    checkpoint()
    def context_text(value,limit):
        if not isinstance(value,str) or len(value)>limit or (value and not value.isprintable()):
            raise ValueError('Некорректный контекст измерения')
        return value
    def keyed(r):
        if not isinstance(r,dict) or not isinstance(r.get('Summary'),dict) or not isinstance(r.get('Queries'),list) or len(r['Queries'])>10000:
            raise ValueError('Некорректный отчёт для сравнения')
        network=r.get('Network',{})
        if not isinstance(network,dict):raise ValueError('Некорректный сетевой блок')
        interface=context_text(network.get('Interface',''),256)
        rows={};all_ips=set();positive=0
        for q in r['Queries']:
            checkpoint()
            try:
                if not isinstance(q,dict) or not isinstance(q.get('DNS'),str):
                    raise ValueError('Некорректный резолвер')
                status,ips=canonical_signature(q)
                key=measurement_key(q)
                if not isinstance(key[2],str) or not key[2] or len(key[2])>64 or not key[2].isprintable() or type(key[3]) is not int or not 1<=key[3]<=65535:
                    raise ValueError('Некорректный ключ измерения')
            except (TypeError,KeyError) as exc:
                raise ValueError('Некорректная строка DNS') from exc
            if key in rows:raise ValueError('Неоднозначные строки отчёта: сравнение невозможно')
            all_ips.update(ips);positive+=status=='OK'
            ctx=(context_text(q.get('Endpoint',''),2048),context_text(q.get('ActualTransport',''),64),interface)
            ms=q.get('DNS_ms')
            latency=ms if status=='OK' and type(ms) in (int,float) and 0<=ms<=1e12 and math.isfinite(ms) else None
            rows[key]=((status,list(ips)),ctx,latency)
        summary=r['Summary']
        counters=(summary.get('Queries'),summary.get('Successful'),summary.get('UniqueIPs'))
        if any(type(v) is not int for v in counters) or counters!=(len(rows),positive,len(all_ips)):
            raise ValueError('Сводка и наблюдения отчёта не согласованы')
        return rows,network
    if not isinstance(left,dict) or not isinstance(right,dict) or not isinstance(left.get('Summary'),dict) or not isinstance(right.get('Summary'),dict):
        raise ValueError('Некорректный отчёт для сравнения')
    domain=left['Summary'].get('Domain')
    if not isinstance(domain,str) or not domain or domain!=right['Summary'].get('Domain'):
        raise ValueError('Сравнивайте один и тот же домен')
    a,na=keyed(left);b,nb=keyed(right)
    common=sorted(a.keys()&b.keys());changes=[];latencies=[];contexts=[];unknown=[];comparable=0
    for k in common:
        checkpoint()
        before,ca,la=a[k];after,cb,lb=b[k]
        same=ca==cb;determinate=before[0] in DETERMINATE and after[0] in DETERMINATE
        if not same:
            contexts.append(dict(Key=list(k),Before=dict(zip(('Endpoint','ActualTransport','Interface'),ca)),After=dict(zip(('Endpoint','ActualTransport','Interface'),cb))))
        if not determinate:unknown.append(list(k))
        if same and determinate:comparable+=1
        if before!=after:
            changes.append(dict(Key=list(k),Before=before,After=after,ConfirmedIPChange=same and determinate and before[1]!=after[1],ContextChanged=not same))
        if same and la is not None and lb is not None:
            latencies.append(dict(Key=list(k),Before_ms=la,After_ms=lb,Delta_ms=round(lb-la,1)))
    def measurements(network):
        return {k:network.get(k,[]) for k in ('PublicIPs','Routes','HTTP','ASN')}
    only_left=[list(k) for k in sorted(a.keys()-b.keys())];only_right=[list(k) for k in sorted(b.keys()-a.keys())]
    confirmed=sum(r['ConfirmedIPChange'] for r in changes)
    route_comparison=__import__('operations').routes(left,right)
    checkpoint()
    return dict(Domain=domain,Common=len(common),Comparable=comparable,Changes=changes,ConfirmedIPChanges=confirmed,OnlyLeft=only_left,OnlyRight=only_right,
                ContextChanges=contexts,UnknownComparisons=unknown,Partial=bool(only_left or only_right or contexts or unknown) or not common,
                LatencyChanges=latencies,NetworkBefore=measurements(na),NetworkAfter=measurements(nb),RouteComparison=route_comparison,
                Note='Сравнение наблюдений; не доказывает причинную роль VPN. Отсутствие подтверждённых изменений не означает полное совпадение.')



def collector_address(url):
    if not isinstance(url,str) or not 1<=len(url)<=2048 or '\\' in url or any(c.isspace() or not c.isprintable() for c in url):raise ValueError('Некорректный URL коллектора')
    u=urlsplit(url); _=u.port
    if not u.hostname or u.username is not None or u.password is not None or '?' in url or '#' in url or u.port==0 or not (u.scheme=='https' or (u.scheme=='http' and u.hostname in ('localhost','127.0.0.1','::1'))):raise ValueError('Коллектор: HTTPS (HTTP только loopback), без учётных данных и параметров')
    from urllib.parse import unquote
    path=unquote(u.path)
    if '\\' in path or any(c.isspace() or not c.isprintable() for c in path) or any(part in ('.','..') for part in path.split('/')) or '%' in path:
        raise ValueError('Неоднозначный путь коллектора')
    return url.rstrip('/')


def agent_send(cfg, report, run_id, require_ack=False):
    from cancellation import checkpoint
    import math
    checkpoint()
    if type(require_ack) is not bool:raise ValueError('require_ack: требуется bool')
    url=cfg.get('CollectorURL'); token=os.environ.get('DNS_CHECKER_AGENT_TOKEN')
    if not url: return
    url=collector_address(url)
    if not token:raise ValueError('Задайте DNS_CHECKER_AGENT_TOKEN')
    timeout=cfg['NetworkTimeout']
    if type(timeout) not in (int,float) or not 0<timeout<=30 or not math.isfinite(timeout):raise ValueError('Некорректный сетевой тайм-аут коллектора')
    deadline=time.monotonic()+min(90,max(1,timeout*3))
    def remaining():
        checkpoint()
        if time.monotonic()>=deadline:raise ValueError('Превышен бюджет подтверждения коллектора')
    with httpx.Client(timeout=timeout,trust_env=False,follow_redirects=False) as c:
        remaining()
        with c.stream('POST',url.rstrip('/')+'/api/v1/ingest',headers={'Authorization':'Bearer '+token,'Accept-Encoding':'identity'},json={'id':run_id,'agent':cfg['AgentName'],'profile':cfg['NetworkProfile'],'report':report}) as r:
            r.raise_for_status()
            checkpoint()
            if time.monotonic()>=deadline:raise ValueError('Превышен бюджет подтверждения коллектора')
            if require_ack:
                from strict_json import loads
                if r.status_code!=200 or r.headers.get('content-encoding','identity').lower()!='identity':raise ValueError('Некорректное подтверждение коллектора')
                raw=bytearray()
                for chunk in r.iter_bytes(chunk_size=4096):
                    checkpoint()
                    raw.extend(chunk)
                    if len(raw)>16384 or time.monotonic()>=deadline:raise ValueError('Превышен бюджет подтверждения коллектора')
                if time.monotonic()>=deadline:raise ValueError('Превышен бюджет подтверждения коллектора')
                ack=loads(raw.decode('utf-8'))
                checkpoint()
                if not isinstance(ack,dict) or ack.get('id')!=run_id or ack.get('status')!='stored':raise ValueError('Нет подтверждения UUID от коллектора')
    remaining()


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
