"""Shared validation for durable notification queue metadata."""
import math

TABLES={'notifications','telegram_outbox'}
MAX_ATTEMPTS=2**31-1


def valid_metadata(row):
    attempts=row['attempts'];due=row['next_try'];error=row['last_error']
    return (type(attempts) is int and 0<=attempts<=MAX_ATTEMPTS and type(due) in (int,float) and 0<=due<=1e12 and math.isfinite(due)
            and isinstance(error,str) and len(error)<=128 and (not error or error.isprintable()))


def claim(c,table,ident,target,agent,now,force,body_limit):
    """Recheck the original agent and destination in the write transaction."""
    if table not in TABLES:raise ValueError('Unknown queue')
    row=c.execute(f'SELECT q.id,q.state,q.next_try,q.last_error,q.attempts,CASE WHEN length(CAST(q.body AS BLOB))<=? THEN q.body ELSE NULL END AS body FROM {table} q JOIN runs r ON r.id=q.id WHERE q.id=? AND q.target=? AND r.agent=?',(body_limit,ident,target,agent)).fetchone()
    if not row or row['state']!='PENDING':return None,'SKIP'
    if not valid_metadata(row) or row['attempts']>=MAX_ATTEMPTS:return None,'INVALID'
    if row['next_try']>now+(3600 if force else 0) or (row['last_error'] in ('IN_FLIGHT','RATE_LIMIT') and row['next_try']>now):
        return None,'SKIP'
    c.execute(f"UPDATE {table} SET attempts=attempts+1,next_try=?,last_error='IN_FLIGHT' WHERE id=?",(now+120,ident))
    return row,'CLAIMED'


def restore_unsent(c,table,row):
    """Restore the exact old schedule only if this worker still owns the lease."""
    if table not in TABLES:raise ValueError('Unknown queue')
    return c.execute(f"UPDATE {table} SET attempts=?,next_try=?,last_error=? WHERE id=? AND attempts=? AND state='PENDING' AND last_error='IN_FLIGHT'",(row['attempts'],row['next_try'],row['last_error'],row['id'],row['attempts']+1)).rowcount


def retry_delay(attempts):
    return min(3600,5*2**min(attempts,10))



def retry_after(value,now=None):
    """Accept bounded delta-seconds or HTTP-date, never a negative delay."""
    import datetime as dt
    from email.utils import parsedate_to_datetime
    if not isinstance(value,str) or not value or len(value)>128:return 0
    if value.isascii() and value.isdecimal():
        return min(86400,int(value))
    try:
        stamp=parsedate_to_datetime(value)
        if stamp.tzinfo is None:return 0
        current=dt.datetime.now(dt.timezone.utc) if now is None else now
        return min(86400,max(0,math.ceil((stamp-current).total_seconds())))
    except (ValueError,TypeError,OverflowError):return 0
