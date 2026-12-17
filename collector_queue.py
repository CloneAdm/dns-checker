"""Lease-aware collector delivery with cooperative cancellation."""
import time
from cancellation import current, scope, Cancelled, checkpoint
from strict_json import loads


def deliver(store, cfg, url, force, stop, send, validate):
    stop = current.get() if stop is None else stop
    results = []
    now = time.time()
    limit = 10 if force else 3
    with store.connect() as c:
        ids = [r[0] for r in c.execute('SELECT o.id FROM outbox o JOIN runs r USING(id) WHERE o.collector=? AND r.agent=? AND o.next_try<=? AND NOT (o.last_error=\'IN_FLIGHT\' AND o.next_try>?) ORDER BY r.received, o.id LIMIT ?', (url,cfg['AgentName'],now if not force else now+3600,now,limit))]
    with scope(stop):
        for ident in ids:
            if stop is not None and stop.is_set():
                break
            with store.connect() as c:
                c.execute('BEGIN IMMEDIATE')
                row = c.execute('SELECT o.*,r.profile,r.payload FROM outbox o JOIN runs r USING(id) WHERE o.id=? AND o.collector=? AND r.agent=?',(ident,url,cfg['AgentName'])).fetchone()
                if not row or row['next_try']>time.time()+(3600 if force else 0):continue
                if row['last_error']=='IN_FLIGHT' and row['next_try']>time.time():continue
                c.execute('UPDATE outbox SET attempts=attempts+1,next_try=?,last_error=? WHERE id=?',(time.time()+120,'IN_FLIGHT',ident))
            try:
                checkpoint()
                payload=loads(row['payload']);validate(payload)
                send({**cfg,'CollectorURL':url,'NetworkProfile':row['profile']},payload,ident,require_ack=True)
            except Exception as exc:
                delay=min(3600,5*2**min(row['attempts'],10));error=type(exc).__name__
                with store.connect() as c:
                    changed=c.execute('UPDATE outbox SET next_try=?,last_error=? WHERE id=? AND attempts=? AND last_error=?',(time.time()+delay,error,ident,row['attempts']+1,'IN_FLIGHT')).rowcount
                results.append({'ID':ident,'Status':'PENDING' if changed else 'SUPERSEDED','Error':error})
                if isinstance(exc,Cancelled):break
            else:
                with store.connect() as c:
                    changed=c.execute('DELETE FROM outbox WHERE id=? AND attempts=? AND last_error=?',(ident,row['attempts']+1,'IN_FLIGHT')).rowcount
                results.append({'ID':ident,'Status':'DELIVERED' if changed else 'SUPERSEDED'})
    return {'Attempts':results,'Pending':store.pending()['Pending']}
