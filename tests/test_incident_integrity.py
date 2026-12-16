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
