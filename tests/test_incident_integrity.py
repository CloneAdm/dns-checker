import pytest
from test_v6 import report


@pytest.mark.parametrize('bad',[None,[],{}, {'Summary':{},'Queries':[None]}])
def test_incident_bad_envelope_ignored(bad):
    from incidents import events
    assert events(report(),bad)==[]


def test_incident_invalid_unique_count_not_alerted():
    from incidents import events
    r=report(status='TIMEOUT');r['Summary']['UniqueIPs']=1
    assert events(report(),r)==[]


def test_incident_different_domain_no_recovery():
    from incidents import events
    old=report(status='TIMEOUT');new=report();new['Summary']['Domain']='other.example'
    assert events(old,new)==[]


def test_incident_unknown_counts_are_explicit():
    from incidents import events
    r=report(status='TIMEOUT')
    detail=events(report(),r)[0][1]
    assert detail['Determinate']==0 and detail['Unknown']==1
    r['Queries'][0]['Status']='NXDOMAIN'
    detail=events(report(),r)[0][1]
    assert detail['Determinate']==1 and detail['Unknown']==0


def test_incident_invalid_context_not_evidence():
    from incidents import events
    r=report(status='TIMEOUT');r['Queries'][0]['Endpoint']='bad\nvalue'
    assert events(report(),r)==[]


def test_incident_cancelled_before_evidence():
    import threading
    from cancellation import scope,Cancelled
    from incidents import events
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):events(None,None)


def test_incident_boolean_count_is_not_integer():
    from incidents import events
    r=report(status='TIMEOUT');r['Summary']['Queries']=True
    assert events(None,r)==[]


def incident_store(tmp_path):
    from observability import Store
    store=Store(tmp_path/'history.db');ident=store.put(report(status='TIMEOUT'))
    return store,ident,'DNS_NO_POSITIVE'


def test_incident_revision_guard_and_history(tmp_path):
    from incident_center import change,status,history
    store,ident,kind=incident_store(tmp_path)
    assert status(store,ident,kind)['Revision']==0
    ack=change(store,ident,kind,'ACK',expected_revision=0)
    assert ack['Revision']>0 and ack['PreviousRevision']==0
    with pytest.raises(ValueError,match='ревизию'):change(store,ident,kind,'CLOSED',expected_revision=0)
    closed=change(store,ident,kind,'CLOSED',expected_revision=ack['Revision'])
    assert closed['Revision']>ack['Revision'] and history(store,ident,kind,1)[0]['revision']==closed['Revision']


def test_incident_idempotent_does_not_advance_revision(tmp_path):
    from incident_center import change
    store,ident,kind=incident_store(tmp_path)
    first=change(store,ident,kind,'ACK')
    again=change(store,ident,kind,'ACK',expected_revision=first['Revision'])
    assert not again['Changed'] and again['Revision']==first['Revision']


@pytest.mark.parametrize('revision',[True,-1,2**63,'1'])
def test_incident_revision_type_guard(tmp_path,revision):
    from incident_center import change
    store,ident,kind=incident_store(tmp_path)
    with pytest.raises(ValueError,match='ревизия'):change(store,ident,kind,'ACK',expected_revision=revision)


def test_incident_change_rollback_on_cancel(tmp_path,monkeypatch):
    import cancellation
    from incident_center import change,history
    store,ident,kind=incident_store(tmp_path)
    calls=[]
    def stop():
        calls.append(1)
        if len(calls)==3:raise cancellation.Cancelled('stop')
    with monkeypatch.context() as patch:
        patch.setattr(cancellation,'checkpoint',stop)
        with pytest.raises(cancellation.Cancelled):change(store,ident,kind,'ACK')
    assert history(store,ident,kind)==[]


@pytest.mark.parametrize('limit',[True,0,101])
def test_incident_history_limit(tmp_path,limit):
    from incident_center import history
    store,ident,kind=incident_store(tmp_path)
    with pytest.raises(ValueError,match='Лимит'):history(store,ident,kind,limit)


@pytest.mark.parametrize('field,value',[('changed','2026-01-01'),('changed','2026-01-01T00:00:00+01:00'),('changed','bad'),('note','private\x1b'),('note','x'*501)])
def test_incident_corrupt_action_not_used_as_revision(tmp_path,field,value):
    from incident_center import change,status,history
    store,ident,kind=incident_store(tmp_path)
    change(store,ident,kind,'ACK')
    with store.connect() as c:c.execute('UPDATE incident_actions SET '+field+'=? WHERE run_id=?',(value,ident))
    with pytest.raises(ValueError,match='Повреждённое'):status(store,ident,kind)
    with pytest.raises(ValueError,match='Повреждённое'):history(store,ident,kind)
    with pytest.raises(ValueError,match='Повреждённое'):change(store,ident,kind,'CLOSED')
    with store.connect() as c:assert c.execute('SELECT count(*) FROM incident_actions').fetchone()[0]==1
