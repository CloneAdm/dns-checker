"""Постоянная очередь подписанных Webhook, без хранения URL и секрета."""
import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlsplit
import httpx
from queue_guard import claim,restore_unsent,retry_delay,retry_after


def destination():
    url = os.environ.get('DNS_CHECKER_WEBHOOK_URL', '')
    secret = os.environ.get('DNS_CHECKER_WEBHOOK_SECRET', '')
    if not 1<=len(url)<=4096 or '\\' in url or any(not c.isprintable() or c.isspace() for c in url):raise ValueError('Некорректный URL Webhook')
    parsed = urlsplit(url)
    port=parsed.port
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or parsed.password is not None or '#' in url or port==0 or not 32<=len(secret)<=4096:
        raise ValueError('Webhook: HTTPS URL и секрет от 32 символов в окружении')
    return url, secret, hashlib.sha256(url.encode()).hexdigest()


def event(cfg, report, comparison):
    count = sum(bool(x.get('ConfirmedIPChange')) for x in (comparison or {}).get('Changes', []))
    if not cfg.get('Webhook') or not count:
        return None
    _, _, target = destination()
    return target, {'schema': 2, 'event': 'dns_change', 'changes': count, 'queries': report['Summary']['Queries'], 'successful': report['Summary']['Successful']}


def insert(conn, run_id, value):
    target, body = value
    conn.execute('INSERT OR IGNORE INTO notifications(id,target,body,created,next_try) VALUES(?,?,?,?,?)', (run_id, target, json.dumps({**body, 'id': run_id}, separators=(',', ':')), time.time(), 0))


def status(store):
    with store.connect() as c:
        counts = dict(c.execute('SELECT state,count(*) FROM notifications GROUP BY state').fetchall())
        rows = c.execute('SELECT id,state,created,attempts,next_try,last_error FROM notifications ORDER BY created DESC LIMIT 100').fetchall()
    return {'Pending': counts.get('PENDING', 0), 'Delivered': counts.get('DELIVERED', 0), 'Entries': [dict(row) for row in rows]}


def deliver(store, cfg, force=False, client_factory=httpx.Client):
    if type(force) is not bool:raise ValueError('force: требуется bool')
    url, secret, target = destination()
    now = time.time()
    results = []
    with store.connect() as c:
        ids = [r[0] for r in c.execute('SELECT n.id FROM notifications n JOIN runs r ON n.id=r.id WHERE n.target=? AND r.agent=? AND n.state=? AND n.next_try<=? ORDER BY n.created,n.id LIMIT ?', (target, cfg['AgentName'], 'PENDING', now + (3600 if force else 0), 10 if force else 3))]
    from cancellation import current,checkpoint,Cancelled
    for ident in ids:
        stop=current.get()
        if stop is not None and stop.is_set():break
        with store.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            row,state=claim(c,'notifications',ident,target,cfg['AgentName'],time.time(),force,65536)
        if state=='INVALID':
            results.append({'ID':ident,'Status':'INVALID'});continue
        if row is None:continue
        sent=False;delay=retry_delay(row['attempts']);error=''
        try:
            from strict_json import loads
            if not isinstance(row['body'],str):raise ValueError('Повреждённое или слишком большое уведомление')
            body = row['body'].encode()
            if len(body)>65536:raise ValueError('Слишком большое уведомление')
            payload=loads(body.decode('utf-8'))
            if not isinstance(payload,dict) or payload.get('id')!=ident:raise ValueError('Повреждённое уведомление')
            if set(payload)!={'id'}:
                fields={'schema','event','changes','queries','successful','id'}
                if set(payload)!=fields or type(payload.get('schema')) is not int or payload['schema']!=2 or payload['event']!='dns_change' or any(type(payload.get(k)) is not int for k in ('changes','queries','successful')) or not 1<=payload['changes']<=payload['queries']<=100000 or not 0<=payload['successful']<=payload['queries']:
                    raise ValueError('Повреждённая схема Webhook')
            stamp = str(int(time.time()))
            signature = hmac.new(secret.encode(), stamp.encode()+b'.'+body, hashlib.sha256).hexdigest()
            checkpoint()
            with client_factory(timeout=cfg['NetworkTimeout'], trust_env=False, follow_redirects=False) as client:
                checkpoint()
                sent=True
                with client.stream('POST',url,content=body,headers={'Content-Type':'application/json', 'X-DNS-Checker-Timestamp':stamp, 'X-DNS-Checker-Signature':'sha256='+signature, 'Idempotency-Key':ident}) as response:
                    if getattr(response,'status_code',None)==429:
                        delay=max(delay,retry_after(response.headers.get('Retry-After')))
                        error='RATE_LIMIT'
                    response.raise_for_status()
        except Cancelled:
            if not sent:
                with store.connect() as c:changed=restore_unsent(c,'notifications',row)
                results.append({'ID':ident,'Status':'PENDING' if changed else 'SUPERSEDED'})
                break
            with store.connect() as c:
                changed=c.execute("UPDATE notifications SET next_try=?,last_error='Cancelled' WHERE id=? AND attempts=? AND last_error='IN_FLIGHT'",(time.time()+retry_delay(row['attempts']),ident,row['attempts']+1)).rowcount
            results.append({'ID':ident,'Status':'PENDING' if changed else 'SUPERSEDED'})
            break
        except Exception as exc:
            with store.connect() as c:
                changed=c.execute('UPDATE notifications SET next_try=?,last_error=? WHERE id=? AND attempts=? AND last_error=?', (time.time()+delay, error or type(exc).__name__, ident,row['attempts']+1,'IN_FLIGHT')).rowcount
            results.append({'ID':ident,'Status':'PENDING' if changed else 'SUPERSEDED'})
        else:
            with store.connect() as c:
                changed=c.execute('UPDATE notifications SET state=?,next_try=0,last_error=? WHERE id=? AND attempts=? AND last_error=?', ('DELIVERED','',ident,row['attempts']+1,'IN_FLIGHT')).rowcount
            results.append({'ID':ident,'Status':'DELIVERED' if changed else 'SUPERSEDED'})
    return {'Attempts':results, 'Pending':status(store)['Pending']}
