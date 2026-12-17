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


@pytest.mark.parametrize('actual',['','unknown','Auto','All'])
def test_matrix_invalid_actual_wire_transport_is_unknown(tmp_path,actual):
    db=Store(tmp_path/'db');r=report();r['Queries'][0]['ActualTransport']=actual
    db.put(r,'one');db.put(r,'two')
    row=latest_matrix(db,'example.com','default')['Rows'][0]
    assert row['Comparable']==0 and row['Status']=='INCONCLUSIVE'


def test_matrix_unique_ip_count_mismatch_excluded(tmp_path):
    db=Store(tmp_path/'db');r=report();r['Summary']['UniqueIPs']=2
    db.put(r,'bad')
    result=latest_matrix(db,'example.com','default')
    assert result['InvalidAgents']==['bad'] and not result['Rows']


def test_matrix_scoped_resolver_excluded(tmp_path):
    db=Store(tmp_path/'db');r=report();r['Queries'][0]['DNS']='fe80::1%eth0'
    db.put(r,'bad')
    result=latest_matrix(db,'example.com','default')
    assert result['InvalidAgents']==['bad'] and not result['Rows']


def test_matrix_matching_agents_with_unknown_third_not_same(tmp_path):
    db=Store(tmp_path/'db')
    db.put(report(),'one');db.put(report(),'two');db.put(report(status='TIMEOUT'),'three')
    row=latest_matrix(db,'example.com','default')['Rows'][0]
    assert row['Partial'] and row['Status']=='INCONCLUSIVE'


def test_matrix_matching_agents_with_missing_third_not_same(tmp_path):
    db=Store(tmp_path/'db');db.put(report(),'one');db.put(report(),'two')
    r=report();r['Queries'][0]['DNS']='1.1.1.1';db.put(r,'three')
    row=next(r for r in latest_matrix(db,'example.com','default')['Rows'] if r['DNS']=='8.8.8.8')
    assert row['MissingAgents']==['three'] and row['Partial'] and row['Status']=='INCONCLUSIVE'


def test_matrix_confirmed_difference_with_unknown_third(tmp_path):
    db=Store(tmp_path/'db')
    db.put(report(),'one');db.put(report('192.0.2.2'),'two');db.put(report(status='TIMEOUT'),'three')
    row=latest_matrix(db,'example.com','default')['Rows'][0]
    assert row['Partial'] and row['Status']=='DIFFERENT'


def test_matrix_interface_context_separates_observations(tmp_path):
    db=Store(tmp_path/'db')
    for agent,iface,address in [('one','eth0','192.0.2.1'),('two','vpn0','192.0.2.2')]:
        r=report(address);r['Network']={'Interface':iface};db.put(r,agent)
    row=latest_matrix(db,'example.com','default')['Rows'][0]
    assert row['Status']=='INCONCLUSIVE' and row['Partial']
    assert {g['Interface'] for g in row['ProvenanceGroups']}=={'eth0','vpn0'}


@pytest.mark.parametrize('interface',[True,[], 'bad\ninterface','x'*257])
def test_matrix_invalid_interface_not_evidence(tmp_path,interface):
    db=Store(tmp_path/'db');r=report();r['Network']={'Interface':interface};db.put(r,'bad')
    result=latest_matrix(db,'example.com','default')
    assert result['InvalidAgents']==['bad'] and result['Rows']==[]


@pytest.mark.parametrize('channel',['heartbeat','collector'])
@pytest.mark.parametrize('timeout',[True,float('nan'),31])
def test_agent_delivery_timeout_validated_before_client(monkeypatch,channel,timeout):
    import agent_health,observability
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','token')
    cfg={'AgentName':'local','NetworkProfile':'default','CollectorURL':'https://collector.example','NetworkTimeout':timeout}
    def factory(**kw):pytest.fail('invalid timeout reached client')
    monkeypatch.setattr(observability.httpx,'Client',factory)
    with pytest.raises(ValueError,match='тайм-аут'):
        if channel=='heartbeat':agent_health.send(cfg,factory)
        else:observability.agent_send(cfg,report(),'test',require_ack=True)


@pytest.mark.parametrize('channel',['heartbeat','collector'])
def test_agent_delivery_client_setup_consumes_deadline(monkeypatch,channel):
    import agent_health,observability
    from types import SimpleNamespace
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','token')
    cfg={'AgentName':'local','NetworkProfile':'default','CollectorURL':'https://collector.example','NetworkTimeout':1}
    clock=[0.0];module=agent_health if channel=='heartbeat' else observability
    monkeypatch.setattr(module,'time',SimpleNamespace(monotonic=lambda:clock[0]))
    class Client:
        def __enter__(self):clock[0]=10;return self
        def __exit__(self,*args):pass
        def stream(self,*args,**kwargs):pytest.fail('expired setup reached network')
    monkeypatch.setattr(observability.httpx,'Client',lambda **kw:Client())
    if channel=='heartbeat':assert agent_health.send(cfg,lambda **kw:Client())['Status']=='ERROR'
    else:
        with pytest.raises(ValueError,match='бюджет'):observability.agent_send(cfg,report(),'test',require_ack=True)


@pytest.mark.parametrize('stamp',['2026-01-01T00:00:00+01:00','2026-01-01T00:00:00.1+00:00'])
def test_heartbeat_noncanonical_received_is_invalid(monkeypatch,stamp):
    import httpx
    from agent_health import send
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','token')
    cfg={'AgentName':'local','CollectorURL':'https://collector.example','NetworkTimeout':2}
    result=send(cfg,lambda **kw:httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(200,json={'Agent':'local','Status':'stored','Received':stamp})),**kw))
    assert result['Status']=='ERROR'


@pytest.mark.parametrize('flag',[1,'false'])
def test_collector_ack_requires_explicit_bool(flag):
    from observability import agent_send
    with pytest.raises(ValueError,match='bool'):agent_send({},None,None,require_ack=flag)
