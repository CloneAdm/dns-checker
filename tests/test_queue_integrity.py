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
