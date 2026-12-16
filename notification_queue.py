"""Постоянная очередь подписанных Webhook, без хранения URL и секрета."""
import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlsplit
import httpx


def destination():
    url = os.environ.get('DNS_CHECKER_WEBHOOK_URL', '')
    secret = os.environ.get('DNS_CHECKER_WEBHOOK_SECRET', '')
    if any(not c.isprintable() or c.isspace() for c in url):raise ValueError('Некорректный URL Webhook')
    parsed = urlsplit(url)
    port=parsed.port
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or parsed.password is not None or '#' in url or port==0 or len(secret) < 32:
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
    url, secret, target = destination()
    now = time.time()
    results = []
    with store.connect() as c:
        ids = [r[0] for r in c.execute('SELECT n.id FROM notifications n JOIN runs r ON n.id=r.id WHERE n.target=? AND r.agent=? AND n.state=? AND n.next_try<=? ORDER BY n.created LIMIT ?', (target, cfg['AgentName'], 'PENDING', now + (3600 if force else 0), 10 if force else 3))]
    from cancellation import current,checkpoint
    for ident in ids:
        stop=current.get()
        if stop is not None and stop.is_set():break
        with store.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT id,state,next_try,last_error,attempts,CASE WHEN length(CAST(body AS BLOB))<=65536 THEN body ELSE NULL END AS body FROM notifications WHERE id=?', (ident,)).fetchone()
            if not row or row['state'] != 'PENDING' or row['next_try'] > time.time() + (3600 if force else 0) or row['last_error'] == 'IN_FLIGHT' and row['next_try'] > time.time():
                continue
            c.execute('UPDATE notifications SET attempts=attempts+1,next_try=?,last_error=? WHERE id=?', (time.time()+120, 'IN_FLIGHT', ident))
        try:
            from strict_json import loads
            if not isinstance(row['body'],str):raise ValueError('Повреждённое или слишком большое уведомление')
            body = row['body'].encode()
            if len(body)>65536:raise ValueError('Слишком большое уведомление')
            payload=loads(body.decode('utf-8'))
            if not isinstance(payload,dict) or payload.get('id')!=ident:raise ValueError('Повреждённое уведомление')
            stamp = str(int(time.time()))
            signature = hmac.new(secret.encode(), stamp.encode()+b'.'+body, hashlib.sha256).hexdigest()
            checkpoint()
            with client_factory(timeout=cfg['NetworkTimeout'], trust_env=False, follow_redirects=False) as client:
                with client.stream('POST',url,content=body,headers={'Content-Type':'application/json', 'X-DNS-Checker-Timestamp':stamp, 'X-DNS-Checker-Signature':'sha256='+signature, 'Idempotency-Key':ident}) as response:
                    response.raise_for_status()
        except Exception as exc:
            with store.connect() as c:
                changed=c.execute('UPDATE notifications SET next_try=?,last_error=? WHERE id=? AND attempts=? AND last_error=?', (time.time()+min(3600,5*2**min(row['attempts'],10)), type(exc).__name__, ident,row['attempts']+1,'IN_FLIGHT')).rowcount
            results.append({'ID':ident,'Status':'PENDING' if changed else 'SUPERSEDED'})
        else:
            with store.connect() as c:
                changed=c.execute('UPDATE notifications SET state=?,next_try=0,last_error=? WHERE id=? AND attempts=? AND last_error=?', ('DELIVERED','',ident,row['attempts']+1,'IN_FLIGHT')).rowcount
            results.append({'ID':ident,'Status':'DELIVERED' if changed else 'SUPERSEDED'})
    return {'Attempts':results, 'Pending':status(store)['Pending']}
