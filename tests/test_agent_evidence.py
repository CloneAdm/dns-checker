import pytest
from test_v6 import report
from observability import Store
from agent_matrix import latest_matrix


@pytest.mark.parametrize('resolver,transport',[('SYSTEM','UDP'),('8.8.8.8','Auto')])
def test_matrix_unknown_route_cannot_compare(tmp_path,resolver,transport):
    db=Store(tmp_path/'db');r=report()
    r['Queries'][0].update(DNS=resolver,Transport=transport)
    db.put(r,'one');db.put(r,'two')
    row=latest_matrix(db,'example.com','default')['Rows'][0]
    assert row['Status']=='INCONCLUSIVE' and row['Comparable']==0


def test_matrix_observed_and_inferred_transport_are_separate(tmp_path):
    db=Store(tmp_path/'db');r=report()
    db.put(r,'legacy');r['Queries'][0]['ActualTransport']='UDP';db.put(r,'actual')
    row=latest_matrix(db,'example.com','default')['Rows'][0]
    assert row['Status']=='INCONCLUSIVE'
    assert {g['Evidence'] for g in row['ProvenanceGroups']}=={'OBSERVED','REQUESTED_ONLY'}


def test_matrix_legacy_transport_evidence_marked(tmp_path):
    db=Store(tmp_path/'db');db.put(report(),'one');db.put(report(),'two')
    row=latest_matrix(db,'example.com','default')['Rows'][0]
    assert row['Status']=='SAME' and row['ProvenanceGroups'][0]['Evidence']=='REQUESTED_ONLY'


def test_matrix_row_budget_before_aggregation(tmp_path,monkeypatch):
    import agent_matrix
    monkeypatch.setattr(agent_matrix,'MAX_ROWS',1)
    db=Store(tmp_path/'db')
    for agent,dns in [('a','1.1.1.1'),('b','8.8.8.8')]:
        r=report();r['Queries'][0]['DNS']=dns;db.put(r,agent)
    result=latest_matrix(db,'example.com','default')
    assert len(result['Rows'])==1 and result['Truncated'] and result['OmittedObservations']==1


@pytest.mark.parametrize('field,value',[('Queries',2),('Successful',0)])
def test_matrix_invalid_summary_not_evidence(tmp_path,field,value):
    db=Store(tmp_path/'db');r=report();r['Summary'][field]=value;db.put(r,'one')
    result=latest_matrix(db,'example.com','default')
    assert result['InvalidAgents']==['one'] and result['Rows']==[]



def test_agent_inventory_counts_invalid_and_future_timestamps(tmp_path):
    import datetime as dt
    from agent_health import inventory
    db=Store(tmp_path/'db')
    now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    with db.connect() as c:
        c.executemany('INSERT INTO agent_heartbeat VALUES(?,?)',[('bad','nonsense'),('future','2026-01-02T00:00:00+00:00')])
    result=inventory(db,now=now)
    assert result['InvalidTimestamps']==1 and result['FutureTimestamps']==1
    assert all(x['HeartbeatStatus']=='UNKNOWN' for x in result['Agents'])


def test_agent_inventory_cancel_while_sampling(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    from agent_health import inventory
    stop=threading.Event()
    def expected():
        yield 'one';stop.set();yield 'two';pytest.fail('continued after cancellation')
    with scope(stop),pytest.raises(Cancelled):inventory(None,expected=expected())


@pytest.mark.parametrize('stamp',[None,True,'x'*65,'2026-01-01'])
def test_heartbeat_ack_invalid_received(monkeypatch,stamp):
    import httpx
    from agent_health import send
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret')
    cfg={'AgentName':'local','CollectorURL':'https://collector.example','NetworkTimeout':2}
    result=send(cfg,lambda **kw:httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,json={'Agent':'local','Status':'stored','Received':stamp})),**kw))
    assert result['Status']=='ERROR'


def test_heartbeat_does_not_count_cancelled_response(monkeypatch):
    import threading,agent_health
    stop=threading.Event()
    def send(cfg):stop.set();return {'Status':'OK'}
    monkeypatch.setattr(agent_health,'send',send)
    result=agent_health.run({},stop=stop,emit=lambda x:pytest.fail('cancelled response emitted'))
    assert result=={'Completed':0,'Errors':0,'Last':None}
