"""Регрессии релизов 13.1–14.0."""
import json
import pytest
import check_dns as d
from test_v6 import config, report


def test_dns_answer_conflicts():
    import dns.message,dns.rrset
    q=dns.message.make_query('example.com','A');r=dns.message.make_response(q)
    run=lambda:d.extract_response(d.load_dns(),r,'A','example.com')
    r.answer.append(dns.rrset.from_text('example.com.',30,'IN','A','192.0.2.1'))
    assert run()[0]=='OK'
    r.answer.append(dns.rrset.from_text('example.com.',30,'IN','CNAME','other.example.'))
    assert run()[0]=='ERROR' and not run()[1]
    r.answer[:]=[dns.rrset.from_text('example.com.',30,'IN','CNAME','example.com.')]
    assert run()[0]=='ERROR'
    r.answer[:]=[dns.rrset.from_text('other.example.',30,'IN','A','192.0.2.2')]
    assert run()[0]=='NO_RECORDS'


def test_sampled_rules_not_full_pass():
    from report_rules import evaluate
    r=report();r['Network']={'ScheduledProbes':{'SelectedIPs':['192.0.2.1'],'TotalIPs':2}}
    r['UniqueIPs']=[{'IP':'192.0.2.1','Ping':'OK'}];r['Ports']=[{'IP':'192.0.2.1','Port':443,'Status':'OPEN'}]
    rules=[{'name':'icmp','kind':'icmp-positive'},{'name':'tcp','kind':'tcp-open','port':443}]
    assert evaluate(r,rules)['Status']=='UNKNOWN'
    r['Network']['ScheduledProbes']['TotalIPs']=1
    assert evaluate(r,rules)['Status']=='PASS'
    r['Ports'][0]['Status']='TIMEOUT';assert evaluate(r,rules)['Status']=='FAIL'


def test_snapshot_rejects_ambiguous_interfaces(tmp_path):
    from network_snapshot import load,compare
    p=tmp_path/'snapshot.json';row={'Name':'eth0','Up':True,'Addresses':['192.0.2.1']}
    net={'Interfaces':[row,row],'DefaultRoutes':[],'SystemDNS':[]}
    p.write_text(json.dumps({'Schema':1,'Network':net}))
    with pytest.raises(ValueError):load(p)
    p.write_text('{"Schema":1,"Schema":1,"Network":{}}')
    with pytest.raises(ValueError):load(p)
    with pytest.raises(ValueError):compare({'Network':net},{'Network':net})


def test_agent_health_invalid_and_future_clock(tmp_path):
    from observability import Store
    from agent_health import inventory
    import datetime as dt
    store=Store(tmp_path/'db');now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    with store.connect() as c:
        c.executemany('INSERT INTO agent_heartbeat VALUES (?,?)',[('future','2026-01-02T00:00:00+00:00'),('bad','broken'),('fresh','2025-12-31T23:59:50+00:00')])
    rows={x['Agent']:x for x in inventory(store,now=now)['Agents']}
    assert rows['future']['HeartbeatStatus']==rows['bad']['HeartbeatStatus']=='UNKNOWN'
    assert rows['fresh']['HeartbeatStatus']=='FRESH'


def test_db_audit_detects_inconsistent_rows(tmp_path):
    from observability import Store
    from database_tools import audit
    store=Store(tmp_path/'db');ident=store.put(report())
    assert audit(store.path)['Status']=='OK'
    with store.connect() as c:
        r=report();r['Queries']=[];c.execute('UPDATE runs SET payload=? WHERE id=?',(json.dumps(r),ident))
    assert audit(store.path)['Examples']==[ident]
    with store.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',('{"Summary":{},"Summary":{}}',ident))
    assert audit(store.path)['Inconsistent']==1


def test_availability_corrupt_payload_unknown(tmp_path):
    from observability import Store
    from availability import summarize
    store=Store(tmp_path/'db');ident=store.put(report(),'pc','direct')
    store.put(report(),'pc','direct')
    with store.connect() as c:c.execute('UPDATE runs SET payload=? WHERE id=?',('not json',ident))
    result=summarize(store,'pc','direct','example.com',rules=[{'name':'dns','kind':'dns-min-percent','minimum':100}])
    assert result['Checks']=={'PASS':1,'FAIL':0,'UNKNOWN':1}


def test_web_schedule_clear_revision(tmp_path):
    import scheduler
    from web_schedule import read,write,Conflict
    p=tmp_path/'schedule.json';rev=read(p,d)['Revision']
    jobs=[{'name':'x','domain':'example.com','interval':30}]
    new=write(p,d,jobs,rev)
    with pytest.raises(Conflict):write(p,d,[],rev)
    with scheduler.exclusive(p):
        with pytest.raises(Conflict):write(p,d,[],new['Revision'])
    assert write(p,d,[],new['Revision'])['Jobs']==[] and not p.exists()


def test_nodata_conflicting_proof_rejected():
    import dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from dnssec_negative import exact_proof
    from test_v12 import signed_fixture
    zone,_,sign,_,_=signed_fixture();name=dns.name.from_text('www.example.')
    response=dns.message.make_response(dns.message.make_query(name,'AAAA'))
    rr=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. A RRSIG NSEC')
    response.authority.extend([rr,sign(rr,zone)])
    assert exact_proof(response,name,rd.AAAA)[0]==rr
    response.authority.append(dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. AAAA RRSIG NSEC'))
    with pytest.raises(ValueError,match='Неоднозначные'):exact_proof(response,name,rd.AAAA)


def test_quic_invalid_endpoint_rejected():
    from secure_lab import quic_probe
    cfg=config()
    for endpoint,transport,port in [('localhost','DoQ',True),('-bad.example','DoQ',853),('bad-.example','DoQ',853),('https://local\nhost/dns-query','H3',443),('https://localhost:8443/dns-query','H3',443)]:
        with pytest.raises(ValueError):quic_probe(cfg,d,'example.com','A','127.0.0.1',endpoint,transport,port)


def test_support_pack_atomic_failure(tmp_path,monkeypatch):
    import support_pack,zipfile,os
    path=tmp_path/'support.zip'
    old=os.link
    monkeypatch.setattr(os,'link',lambda *a:(_ for _ in ()).throw(OSError('publication failure')))
    with pytest.raises(OSError):support_pack.create(path,report())
    assert not path.exists() and not list(tmp_path.iterdir())
    monkeypatch.setattr(os,'link',old)
    support_pack.create(path,report())
    with zipfile.ZipFile(path) as z:assert z.testzip() is None
    before=path.read_bytes()
    with pytest.raises(FileExistsError):support_pack.create(path,report())
    assert path.read_bytes()==before


def test_dnssec_signed_dname_redirection():
    import dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from trust_chain import chain
    from test_v12 import signed_fixture
    zone,responses,sign,add,anchor=signed_fixture()
    owner=dns.name.from_text('old.example.');name=dns.name.from_text('www.old.example.');target=dns.name.from_text('www.new.example.')
    rr=dns.rrset.from_text(owner,60,'IN','DNAME','new.example.')
    alias=dns.rrset.from_text(name,60,'IN','CNAME',str(target))
    r=dns.message.make_response(dns.message.make_query(name,'A'));r.answer.extend([rr,sign(rr,zone),alias]);responses[(name,rd.A)]=r
    add(dns.rrset.from_text(target,60,'IN','A','192.0.2.4'),zone)
    run=lambda:chain(lambda n,k:responses[(n,k)],str(name),'A',[anchor])
    result=run();assert result['Status']=='VALID' and result['CanonicalName']==str(target) and result['CNAME'][0]['DNAMEOwner']==str(owner)
    r.answer[-1]=dns.rrset.from_text(name,60,'IN','CNAME','bad.example.')
    assert run()['Status']=='INVALID_SIGNATURE'
    r.answer[-1]=alias;r.answer.pop(1)
    assert run()['Status']!='VALID'



@pytest.mark.parametrize('kind',['icmp-positive','tcp-open'])
def test_rule_positive_network_requires_consistent_dns_evidence(kind):
    from report_rules import evaluate
    r=report()
    r['UniqueIPs']=[{'IP':'192.0.2.1','Ping':'OK'}];r['Ports']=[{'IP':'192.0.2.1','Port':443,'Status':'OPEN'}]
    rule={'name':'check','kind':kind}
    if kind=='tcp-open':rule['port']=443
    assert evaluate(r,[rule])['Status']=='PASS'
    r['Queries'].append(dict(r['Queries'][0]))
    r['Summary']['Queries']=2;r['Summary']['Successful']=2
    assert evaluate(r,[rule])['Status']=='UNKNOWN'
