"""Постоянная очередь Telegram. Токен и адрес чата остаются в окружении."""
import hashlib
import json
import os
import re
import time
import httpx
from queue_guard import claim,restore_unsent,retry_delay


def destination():
    token=os.environ.get('DNS_CHECKER_TELEGRAM_TOKEN','')
    chat=os.environ.get('DNS_CHECKER_TELEGRAM_CHAT_ID','')
    if len(token)>256 or len(chat)>128 or not re.fullmatch(r'\d+:[A-Za-z0-9_-]+',token) or not re.fullmatch(r'-?\d+|@[A-Za-z0-9_]{5,}',chat):
        raise ValueError('Telegram: задайте токен и идентификатор чата в окружении')
    return token,chat,hashlib.sha256((token+'\0'+chat).encode()).hexdigest()


def event(cfg,report,comparison):
    changes=[x for x in (comparison or {}).get('Changes',[]) if x.get('ConfirmedIPChange')]
    if not cfg.get('Telegram') or not changes:return None
    _,_,target=destination()
    # Сводка без сырых ошибок, токенов и адресов DNS; домен и профиль явно раскрываются получателю.
    text=f"DNS Checker: {report['Summary']['Domain']}\nПрофиль: {cfg['NetworkProfile']}\nИзменений DNS: {len(changes)}"
    return target,text[:3500]


def insert(c,ident,value):
    target,text=value
    c.execute('INSERT OR IGNORE INTO telegram_outbox(id,target,body,created,next_try) VALUES(?,?,?,?,0)',(ident,target,text+'\nID: '+ident,time.time()))


def status(store):
    with store.connect() as c:
        counts=dict(c.execute('SELECT state,count(*) FROM telegram_outbox GROUP BY state').fetchall())
        rows=c.execute('SELECT id,state,attempts,created,next_try,last_error FROM telegram_outbox ORDER BY created DESC LIMIT 100').fetchall()
    return {'Pending':counts.get('PENDING',0),'Delivered':counts.get('DELIVERED',0),'Entries':[dict(r) for r in rows]}


def read_response(response,deadline):
    from cancellation import checkpoint
    checkpoint()
    from strict_json import loads
    if response.headers.get('content-encoding','identity').lower()!='identity':
        raise ValueError('Неожиданное сжатие Telegram')
    raw=bytearray()
    for chunk in response.iter_bytes(chunk_size=4096):
        checkpoint()
        raw.extend(chunk)
        if len(raw)>65536 or time.monotonic()>=deadline:
            raise ValueError('Превышен бюджет Telegram')
    if time.monotonic()>=deadline:raise ValueError('Превышен бюджет Telegram')
    result=loads(raw.decode('utf-8'))
    if not isinstance(result,dict):raise ValueError('Некорректный ответ Telegram')
    return result


def deliver(store,cfg,force=False,client_factory=httpx.Client):
    if type(force) is not bool:raise ValueError('force: требуется bool')
    token,chat,target=destination(); attempts=[]
    with store.connect() as c:
        ids=[r[0] for r in c.execute("SELECT t.id FROM telegram_outbox t JOIN runs r ON t.id=r.id WHERE t.target=? AND r.agent=? AND t.state='PENDING' AND t.next_try<=? ORDER BY t.created,t.id LIMIT ?",(target,cfg['AgentName'],time.time()+(3600 if force else 0),10 if force else 3))]
    from cancellation import current,checkpoint,Cancelled
    for ident in ids:
        stop=current.get()
        if stop is not None and stop.is_set():break
        with store.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            row,state=claim(c,'telegram_outbox',ident,target,cfg['AgentName'],time.time(),force,16384)
        if state=='INVALID':
            attempts.append({'ID':ident,'Status':'INVALID'});continue
        if row is None:continue
        sent=False
        delay=retry_delay(row['attempts']);error=''
        try:
            if not isinstance(row['body'],str) or len(row['body'])>4096 or not row['body'].endswith('\nID: '+ident):raise ValueError('Повреждённое сообщение Telegram')
            checkpoint()
            with client_factory(timeout=cfg['NetworkTimeout'],trust_env=False,follow_redirects=False) as client:
                deadline=time.monotonic()+min(90,max(1,cfg['NetworkTimeout']*3))
                checkpoint()
                sent=True
                with client.stream('POST','https://api.telegram.org/bot'+token+'/sendMessage',json={'chat_id':chat,'text':row['body']},headers={'Accept-Encoding':'identity'}) as response:
                    if response.status_code==429:
                        try:
                            retry=read_response(response,deadline)['parameters']['retry_after']
                            if type(retry) is int and retry>0:delay=max(delay,min(86400,retry))
                        except (ValueError,TypeError,KeyError,httpx.HTTPError):pass
                    response.raise_for_status()
                    if response.status_code!=200 or read_response(response,deadline).get('ok') is not True:raise ValueError('Telegram не подтвердил сообщение')
        except Cancelled:
            if not sent:
                with store.connect() as c:changed=restore_unsent(c,'telegram_outbox',row)
                attempts.append({'ID':ident,'Status':'PENDING' if changed else 'SUPERSEDED'})
                break
            error='Cancelled'
        except Exception as exc:
            error=type(exc).__name__
            # Не сохраняем исключение или URL: в URL присутствует токен.
            if isinstance(exc,httpx.HTTPStatusError) and exc.response.status_code==429:
                error='RATE_LIMIT'
        with store.connect() as c:
            changed=c.execute('UPDATE telegram_outbox SET state=?,next_try=?,last_error=? WHERE id=? AND attempts=? AND last_error=?',('PENDING' if error else 'DELIVERED',time.time()+delay if error else 0,error,ident,row['attempts']+1,'IN_FLIGHT')).rowcount
        attempts.append({'ID':ident,'Status':('PENDING' if error else 'DELIVERED') if changed else 'SUPERSEDED'})
    return {'Attempts':attempts,'Pending':status(store)['Pending']}
