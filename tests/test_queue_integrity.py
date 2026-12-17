import pytest
from test_v6 import report
from observability import Store


def queued(tmp_path,monkeypatch,telegram):
    import telegram_queue as t,notification_queue as n
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://hook.example')
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','s'*32)
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc')
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42')
    db=Store(tmp_path/'db')
    if telegram:
        mod=t;table='telegram_outbox';ident=db.put(report(),telegram_notice=(t.destination()[2],'test'))
    else:
        mod=n;table='notifications';ident=db.put(report(),notification=(n.destination()[2],{}))
    return db,mod,table,ident,{'AgentName':'local','NetworkTimeout':2}


@pytest.mark.parametrize('telegram',[False,True])
@pytest.mark.parametrize('attempts',[-1,'invalid',2**31])
def test_notification_invalid_attempt_metadata_never_sent(tmp_path,monkeypatch,telegram,attempts):
    db,mod,table,ident,cfg=queued(tmp_path,monkeypatch,telegram)
    with db.connect() as c:c.execute(f'UPDATE {table} SET attempts=? WHERE id=?',(attempts,ident))
    result=mod.deliver(db,cfg,client_factory=lambda **kw:pytest.fail('invalid metadata sent'))
    assert result['Pending']==1 and result['Attempts'][0]['Status']=='INVALID'


@pytest.mark.parametrize('telegram',[False,True])
def test_notification_unsent_cancel_restores_claim(tmp_path,monkeypatch,telegram):
    import threading
    from cancellation import scope
    db,mod,table,ident,cfg=queued(tmp_path,monkeypatch,telegram)
    stop=threading.Event()
    class Client:
        def __enter__(self):stop.set();return self
        def __exit__(self,*args):pass
        def stream(self,*args,**kw):pytest.fail('sent after cancellation')
    with scope(stop):
        result=mod.deliver(db,cfg,client_factory=lambda **kw:Client())
    entry=mod.status(db)['Entries'][0]
    assert result['Pending']==1 and entry['attempts']==0 and entry['next_try']==0 and entry['last_error']==''


@pytest.mark.parametrize('telegram',[False,True])
def test_notification_claim_rechecks_destination(tmp_path,monkeypatch,telegram):
    from contextlib import contextmanager
    db,mod,table,ident,cfg=queued(tmp_path,monkeypatch,telegram)
    original=db.connect;calls=[]
    @contextmanager
    def connect():
        calls.append(1)
        with original() as c:yield c
        if len(calls)==1:
            with original() as c:c.execute(f'UPDATE {table} SET target=? WHERE id=?',('other',ident))
    monkeypatch.setattr(db,'connect',connect)
    result=mod.deliver(db,cfg,client_factory=lambda **kw:pytest.fail('changed target sent'))
    assert result['Pending']==1 and result['Attempts']==[]



@pytest.mark.parametrize('value,expected',[('300',300),('999999',86400),('-10',0),('bad',0)])
def test_queue_retry_after_seconds(value,expected):
    from queue_guard import retry_after
    assert retry_after(value)==expected


def test_queue_retry_after_http_date():
    import datetime as dt
    from queue_guard import retry_after
    now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    assert retry_after('Thu, 01 Jan 2026 00:05:00 GMT',now)==300


def test_webhook_retry_after_cannot_be_forced(tmp_path,monkeypatch):
    import httpx,time
    db,mod,table,ident,cfg=queued(tmp_path,monkeypatch,False)
    def client(**kw):
        return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(429,headers={'Retry-After':'300'})),**kw)
    assert mod.deliver(db,cfg,client_factory=client)['Pending']==1
    entry=mod.status(db)['Entries'][0]
    assert entry['last_error']=='RATE_LIMIT' and entry['next_try']>=time.time()+290
    assert mod.deliver(db,cfg,force=True,client_factory=lambda **kw:pytest.fail('rate limit bypass'))['Attempts']==[]


@pytest.mark.parametrize('extra',[{'private':'secret'},{'schema':True},{'schema':2,'event':'dns_change','changes':10,'queries':1,'successful':1}])
def test_webhook_invalid_schema_never_transmitted(tmp_path,monkeypatch,extra):
    import json
    db,mod,table,ident,cfg=queued(tmp_path,monkeypatch,False)
    with db.connect() as c:c.execute('UPDATE notifications SET body=? WHERE id=?',(json.dumps({'id':ident,**extra}),ident))
    assert mod.deliver(db,cfg,client_factory=lambda **kw:pytest.fail('corrupt body sent'))['Pending']==1


def test_telegram_non_200_ack_not_delivered(tmp_path,monkeypatch):
    import httpx
    db,mod,table,ident,cfg=queued(tmp_path,monkeypatch,True)
    def client(**kw):
        return httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(201,json={'ok':True})),**kw)
    assert mod.deliver(db,cfg,client_factory=client)['Pending']==1


@pytest.mark.parametrize('telegram',[False,True])
def test_notification_attempt_ceiling_no_claim(tmp_path,monkeypatch,telegram):
    db,mod,table,ident,cfg=queued(tmp_path,monkeypatch,telegram)
    with db.connect() as c:c.execute(f'UPDATE {table} SET attempts=? WHERE id=?',(2**31-1,ident))
    result=mod.deliver(db,cfg,client_factory=lambda **kw:pytest.fail('exhausted attempt budget'))
    assert result['Attempts']==[{'ID':ident,'Status':'INVALID'}]
    assert mod.status(db)['Entries'][0]['attempts']==2**31-1


@pytest.mark.parametrize('attempts',[-1,'invalid',2**31-1])
def test_collector_attempt_metadata_guard(tmp_path,monkeypatch,attempts):
    import observability
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','token')
    db=Store(tmp_path/'db');url='https://collector.example'
    ident=db.put(report(),collector=url)
    with db.connect() as c:c.execute('UPDATE outbox SET attempts=? WHERE id=?',(attempts,ident))
    monkeypatch.setattr(observability,'agent_send',lambda *a,**kw:pytest.fail('invalid queue sent'))
    result=db.deliver({'CollectorURL':url,'AgentName':'local'})
    assert result['Attempts']==[{'ID':ident,'Status':'INVALID'}] and result['Pending']==1


def test_collector_unsent_cancel_restores_schedule(tmp_path,monkeypatch):
    import threading,observability
    from cancellation import scope
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','token')
    db=Store(tmp_path/'db');url='https://collector.example'
    ident=db.put(report(),collector=url);stop=threading.Event()
    original=observability.decode_indexed_report
    def decode(*args):
        value=original(*args);stop.set();return value
    monkeypatch.setattr(observability,'decode_indexed_report',decode)
    monkeypatch.setattr(observability,'agent_send',lambda *a,**kw:pytest.fail('cancelled payload sent'))
    with scope(stop):result=db.deliver({'CollectorURL':url,'AgentName':'local'})
    assert result['Attempts']==[{'ID':ident,'Status':'PENDING'}]
    assert db.pending()['Entries'][0]['attempts']==0


@pytest.mark.parametrize('channel',['collector','webhook','telegram'])
def test_queue_force_requires_explicit_bool(channel):
    import notification_queue,telegram_queue
    call=Store.deliver if channel=='collector' else (notification_queue.deliver if channel=='webhook' else telegram_queue.deliver)
    with pytest.raises(ValueError,match='bool'):call(None,{},force='false')
