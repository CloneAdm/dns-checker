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
