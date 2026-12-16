"""Регрессии стабилизации 12.1–13.0."""
import json
import pytest
import check_dns as d
from test_v6 import config, report


def test_strict_local_json(tmp_path):
    from strict_json import loads,read_file
    import scheduler,report_rules
    p=tmp_path/'local.json'
    p.write_text('{"Domain":"a.example","Domain":"b.example"}')
    with pytest.raises(SystemExit):d.parse_args(['--config',str(p),'--run'])
    p.write_text('[{"name":"x","name":"y"}]')
    for func in (lambda:scheduler.load(p,d),lambda:report_rules.load(p)):
        with pytest.raises(ValueError):func()
    with pytest.raises(ValueError):loads('['*3000+'0'+']'*3000)
    with pytest.raises(ValueError):read_file(p,2)
    p.write_bytes(b'\xef\xbb\xbf{"x":1}');assert read_file(p)=={'x':1}


def test_external_auxiliary_shapes(tmp_path):
    from fastapi.testclient import TestClient
    from web_dashboard import create_app
    import uuid
    client=TestClient(create_app(tmp_path/'db',agent_tokens={'pc':'a'*32}))
    for key,value in [('Ports',[None]),('UniqueIPs',[{'IP':'bad'}]),('Network',{'HTTP':[{'HTTPStatus':True}]}),('Network',{'Routes':[{'Output':123}]}),('Network',{'Interface':[]})]:
        r=report();r[key]=value
        resp=client.post('/api/v1/ingest',json={'id':str(uuid.uuid4()),'agent':'pc','profile':'direct','report':r},headers={'Authorization':'Bearer '+'a'*32})
        assert resp.status_code==400,(key,resp.text)

    from collector_validation import validate
    r=report();r['UniqueIPs']=[{'IP':'192.0.2.1','Resolvers':1,'Ping':'OK'}]
    assert validate(r)==r

def test_idempotency_key_order(tmp_path):
    from observability import Store
    from collector_validation import validate
    store=Store(tmp_path/'db');r=report();ident=store.put(r)
    reordered=json.loads(json.dumps(r,sort_keys=True))
    assert store.put(reordered,run_id=ident)==ident and len(store.list())==1
    reordered['Queries'][0]['DNS_ms']=12.0
    with pytest.raises(ValueError):store.put(reordered,run_id=ident)
    r['Queries'].append(r['Queries'][0].copy());r['Summary'].update(Queries=2,Successful=2)
    with pytest.raises(ValueError,match='Повторная'):validate(r)


def test_stale_delivery_cannot_overwrite_new_lease(tmp_path,monkeypatch):
    import observability as o,notification_queue as n,telegram_queue as t
    store=o.Store(tmp_path/'db');cfg=config();cfg['CollectorURL']='https://collector.example'
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','token');monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://hook.example');monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET','a'*32)
    monkeypatch.setenv('DNS_CHECKER_TELEGRAM_TOKEN','123:abc');monkeypatch.setenv('DNS_CHECKER_TELEGRAM_CHAT_ID','42')
    ident=store.put(report(),collector=cfg['CollectorURL'],notification=(n.destination()[2],{}),telegram_notice=(t.destination()[2],'test'))
    def supersede(table):
        with store.connect() as c:c.execute('UPDATE '+table+' SET attempts=attempts+1,next_try=9999999999,last_error="IN_FLIGHT" WHERE id=?',(ident,))
    monkeypatch.setattr(o,'agent_send',lambda *a,**k:supersede('outbox'))
    assert store.deliver(cfg)['Attempts'][0]['Status']=='SUPERSEDED'
    def client(table):
        class Client:
            def __init__(self,**kw):pass
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def post(self,*a,**k):supersede(table);raise OSError('late')
            stream=post
        return Client
    assert n.deliver(store,cfg,client_factory=client('notifications'))['Attempts'][0]['Status']=='SUPERSEDED'
    assert t.deliver(store,cfg,client_factory=client('telegram_outbox'))['Attempts'][0]['Status']=='SUPERSEDED'
    for table in ('outbox','notifications','telegram_outbox'):
        with store.connect() as c:
            assert tuple(c.execute('SELECT attempts,next_try,last_error FROM '+table+' WHERE id=?',(ident,)).fetchone())==(2,9999999999,'IN_FLIGHT')


def test_rules_missing_measurements_unknown():
    from report_rules import evaluate,validate_rules
    r=report();r['UniqueIPs']=[{'Ping':'OK'},{'Ping':'SKIP'}];r['Ports']=[{'Port':443,'Status':'ERROR'}];r['Network']={'HTTP':[{'HTTPStatus':200},{'HTTPStatus':None}]}
    rules=[{'name':'icmp','kind':'icmp-positive'},{'name':'tcp','kind':'tcp-open','port':443},{'name':'http','kind':'http-status','status':200}]
    assert [x['Status'] for x in evaluate(r,rules)['Results']]==['UNKNOWN']*3
    r['UniqueIPs'][1]['Ping']='FAIL';r['Ports'][0]['Status']='REFUSED';r['Network']['HTTP'][1]['HTTPStatus']=503
    assert [x['Status'] for x in evaluate(r,rules)['Results']]==['FAIL']*3
    with pytest.raises(ValueError):validate_rules([{'name':'x','kind':'http-status','status':True}])


def test_availability_empty_rules_validation_and_utc(tmp_path):
    import datetime as dt
    from observability import Store
    from availability import summarize
    store=Store(tmp_path/'db')
    with pytest.raises(ValueError):summarize(store,'pc','direct','example.com',rules=[{'name':'x','kind':'shell'}])
    with pytest.raises(ValueError):summarize(store,'pc','direct','example.com',now=dt.datetime(2025,1,1))
    store.put(report(),'pc','direct')
    now=dt.datetime.now(dt.timezone(dt.timedelta(hours=3)))
    result=summarize(store,'pc','direct','example.com',now=now,interval=60)
    assert result['Reports']==1 and result['Coverage']['ObservedSlots']==1 and result['ToUTC'].endswith('+00:00')


def test_backup_rotation_ignores_corrupt_future_file(tmp_path):
    from pathlib import Path
    from observability import Store
    from backup_policy import rotate
    store=Store(tmp_path/'db');store.put(report());directory=tmp_path/'backups'
    first=rotate(store.path,directory,2);old=Path(first['Path'])
    prefix=old.name.split('-')[:3];bad=directory/('-'.join(prefix)+'-99991231T235959999999Z-'+'a'*32+'.sqlite3');bad.write_bytes(b'broken')
    second=rotate(store.path,directory,2)
    assert old.exists() and Path(second['Path']).exists() and bad.exists() and bad.name in second['Skipped']
    third=rotate(store.path,directory,2)
    assert not old.exists() and Path(second['Path']).exists() and Path(third['Path']).exists() and bad.exists()


def test_ddr_candidate_budget_and_protocols():
    import dns.message,dns.rrset,ddr
    q=dns.message.make_query('_dns.resolver.arpa.','SVCB');r=dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text('_dns.resolver.arpa.',60,'IN','SVCB','1 dns.example. alpn=h2','2 dns.example. alpn=unknown','3 dns.example. alpn=dot'))
    assert [x['Status'] for x in ddr.candidates(r)['Candidates']]==['UNSUPPORTED','UNSUPPORTED','UNVERIFIED']
    r.answer*=40
    assert len(ddr.candidates(r)['Candidates'])==32


def test_dnssec_ambiguous_rrset_rejected():
    import dns.name,dns.rrset,dns.message,dns.rdatatype as rd
    from trust_chain import chain
    from test_v12 import signed_fixture
    zone,responses,sign,add,anchor=signed_fixture();name=dns.name.from_text('www.example.')
    response=add(dns.rrset.from_text(name,60,'IN','A','192.0.2.1'),zone)
    run=lambda:chain(lambda n,k:responses[(n,k)],str(name),'A',[anchor])
    assert run()['Status']=='VALID'
    response.answer.append(dns.rrset.from_text(name,60,'IN','A','192.0.2.2'))
    assert run()['Status']!='VALID'
    from dnssec_negative import exact_proof
    r=dns.message.make_response(dns.message.make_query(name,'AAAA'))
    rr=dns.rrset.from_text(name,60,'IN','NSEC','zzz.example. A NSEC RRSIG')
    r.authority.extend([rr]*33)
    with pytest.raises(ValueError,match='Слишком много'):exact_proof(r,name,rd.AAAA)


def test_ambiguous_historical_comparison():
    from observability import compare_reports
    r=report();r['Queries'].append(r['Queries'][0].copy())
    with pytest.raises(ValueError,match='Неоднозначные'):compare_reports(r,report())


def test_ambiguous_history_does_not_prevent_persistence(tmp_path):
    from observability import Store
    from suite import enrich
    from agent_matrix import latest_matrix
    cfg=config('--sqlite','--database',str(tmp_path/'db.sqlite3'))
    store=Store(cfg['Database']);r=report();r['Queries'].append(r['Queries'][0].copy());r['Summary'].update(Queries=2,Successful=2)
    store.put(r)
    assert latest_matrix(store,'example.com','default')['Rows'][0]['Agents']['local'][0]=='AMBIGUOUS'
    emitted=[];enrich(cfg,report(),emitted.append)
    assert len(store.list())==2 and any('История неоднозначна' in line for line in emitted)

@pytest.mark.parametrize('corruption',['oversize','index'])
def test_agent_matrix_excludes_corrupt_payload(tmp_path,corruption):
    from observability import Store,MAX_REPORT
    from agent_matrix import latest_matrix
    store=Store(tmp_path/'db');ident=store.put(report(),'pc')
    with store.connect() as c:
        if corruption=='oversize':c.execute('UPDATE runs SET payload=? WHERE id=?',('x'*(MAX_REPORT+1),ident))
        else:c.execute('UPDATE runs SET successful=0 WHERE id=?',(ident,))
    result=latest_matrix(store,'example.com','default')
    assert result['InvalidAgents']==['pc'] and result['Rows']==[]

def test_agent_matrix_normalizes_ipv6(tmp_path):
    from observability import Store
    from agent_matrix import latest_matrix
    store=Store(tmp_path/'db')
    for agent,resolver,answer in [('one','2001:0db8::53','2001:0db8::1'),('two','2001:db8::53','2001:db8::1')]:
        r=report(answer);r['Queries'][0].update(DNS=resolver,Type='AAAA');store.put(r,agent)
    rows=latest_matrix(store,'example.com','default')['Rows']
    assert len(rows)==1 and rows[0]['Status']=='SAME' and rows[0]['Comparable']==2


def test_agent_matrix_wrong_family_is_ambiguous(tmp_path):
    from observability import Store
    from agent_matrix import latest_matrix
    store=Store(tmp_path/'db');store.put(report('2001:db8::1'),'bad')
    result=latest_matrix(store,'example.com','default')['Rows'][0]
    assert result['Agents']['bad'][0]=='AMBIGUOUS' and result['Status']=='INCONCLUSIVE'

def test_agent_matrix_excludes_future_received(tmp_path):
    from observability import Store
    from agent_matrix import latest_matrix
    store=Store(tmp_path/'db');ident=store.put(report(),'future')
    with store.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',('9999-01-01T00:00:00+00:00',ident))
    assert latest_matrix(store,'example.com','default')['Agents']==[]


def test_agent_matrix_marks_truncated_agent_sample(tmp_path):
    from observability import Store
    from agent_matrix import latest_matrix
    store=Store(tmp_path/'db')
    for i in range(51):store.put(report(),f'agent-{i:02}')
    result=latest_matrix(store,'example.com','default')
    assert len(result['Agents'])==50 and result['Truncated']

def test_history_comparison_normalizes_ipv6():
    from observability import compare_reports
    a,b=report('2001:0db8::1'),report('2001:db8::1')
    a['Queries'][0].update(DNS='2001:0db8::53',Type='AAAA')
    b['Queries'][0].update(DNS='2001:db8::53',Type='AAAA')
    result=compare_reports(a,b)
    assert result['Common']==1 and result['Changes']==[] and len(result['LatencyChanges'])==1


@pytest.mark.parametrize('records',[{'2001:0db8::1':30,'2001:db8::1':30},{'192.0.2.1':30}])
def test_history_comparison_invalid_ipv6_records(records):
    from observability import compare_reports
    a=report('2001:db8::1');a['Queries'][0].update(Type='AAAA',Records=records)
    with pytest.raises(ValueError):compare_reports(a,a)

def test_incidents_do_not_report_equivalent_ipv6():
    from incidents import events
    a,b=report('2001:0db8::1'),report('2001:db8::1')
    a['Queries'][0].update(Type='AAAA',DNS='2001:0db8::53')
    b['Queries'][0].update(Type='AAAA',DNS='2001:db8::53')
    assert events(a,b)==[]


def test_incidents_do_not_alert_on_ambiguous_failed_rows():
    from incidents import events
    a=report(status='TIMEOUT')
    a['Queries'].append(a['Queries'][0].copy());a['Summary']['Queries']=2
    assert events(None,a)==[]

def test_report_complexity_rejected_before_json_serialization(monkeypatch):
    import observability
    r=report();r['Extra']=[0]*250001
    monkeypatch.setattr(observability.json,'dumps',lambda *a,**kw:pytest.fail('oversized structure serialized'))
    with pytest.raises(ValueError,match='сложный'):observability.validate_report(r)

@pytest.mark.parametrize('latest',[False,True])
def test_history_reads_reject_index_mismatch(tmp_path,latest):
    from observability import Store
    store=Store(tmp_path/'db');ident=store.put(report())
    with store.connect() as c:c.execute('UPDATE runs SET successful=0 WHERE id=?',(ident,))
    with pytest.raises(ValueError,match='Индекс'):
        store.latest('local','default','example.com') if latest else store.get(ident)

@pytest.mark.parametrize('days',[True,-1,3651])
def test_prune_invalid_retention_preserves_history(tmp_path,days):
    from observability import Store
    store=Store(tmp_path/'db');ident=store.put(report())
    with pytest.raises(ValueError):store.prune(days)
    assert store.get(ident)==report()

def test_history_tied_timestamps_have_stable_order(tmp_path):
    from observability import Store
    store=Store(tmp_path/'db')
    a=store.put(report('192.0.2.1'),run_id='00000000-0000-4000-8000-000000000001')
    b=store.put(report('192.0.2.2'),run_id='00000000-0000-4000-8000-000000000002')
    with store.connect() as c:c.execute('UPDATE runs SET received=?',('2026-01-01T00:00:00+00:00',))
    assert [r['id'] for r in store.list()]==[b,a]
    assert store.latest('local','default','example.com')==store.get(b)

def test_agent_matrix_cancel_before_open():
    import threading
    from cancellation import scope,Cancelled
    from agent_matrix import latest_matrix
    class NoStore:
        def connect(self):pytest.fail('SQLite opened after cancellation')
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        latest_matrix(NoStore(),'example.com','default')


def test_agent_matrix_cancel_during_report(tmp_path,monkeypatch):
    import threading,observability
    from cancellation import scope,Cancelled
    from agent_matrix import latest_matrix
    store=observability.Store(tmp_path/'db');store.put(report(),'pc')
    stop=threading.Event();original=observability.validate_report
    def checked(value):
        result=original(value);stop.set();return result
    monkeypatch.setattr(observability,'validate_report',checked)
    with scope(stop),pytest.raises(Cancelled):
        latest_matrix(store,'example.com','default')

@pytest.mark.parametrize('domain',['example .com','example\n.com'])
def test_matrix_rejects_invalid_domain_before_sql(domain):
    from agent_matrix import latest_matrix
    class NoStore:
        def connect(self):pytest.fail('invalid domain reached SQLite')
    with pytest.raises(ValueError,match='домен'):latest_matrix(NoStore(),domain,'default')

def test_matrix_excludes_invalid_agent_names(tmp_path):
    from observability import Store
    from agent_matrix import latest_matrix
    store=Store(tmp_path/'db');ident=store.put(report(),'bad');store.put(report(),'good')
    with store.connect() as c:c.execute('UPDATE runs SET agent=? WHERE id=?',('bad\nname',ident))
    result=latest_matrix(store,'example.com','default')
    assert [row['agent'] for row in result['Agents']]==['good']
    assert result['InvalidSampledNames']==1 and result['Rows'][0]['Comparable']==1

@pytest.mark.parametrize('now',[False,0,'2026-01-01'])
def test_availability_rejects_invalid_explicit_time(now):
    from availability import summarize
    class NoStore:
        def connect(self):pytest.fail('invalid time reached SQLite')
    with pytest.raises(ValueError,match='время'):summarize(NoStore(),'pc','direct','example.com',now=now)

@pytest.mark.parametrize('domain',['example .com','example\n.com'])
def test_availability_rejects_invalid_domain_before_sql(domain):
    from availability import summarize
    class NoStore:
        def connect(self):pytest.fail('invalid domain reached SQLite')
    with pytest.raises(ValueError,match='домен'):summarize(NoStore(),'pc','direct',domain)

def test_rules_load_cancel_before_stat(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    from report_rules import load
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):load(tmp_path/'missing.json')

@pytest.mark.parametrize('count',[1,2])
def test_rules_evaluation_cancel_during_rule(monkeypatch,count):
    import threading,report_rules
    from cancellation import scope,Cancelled
    stop=threading.Event();original=report_rules._all;calls=[]
    def interrupted(states):
        calls.append(states);stop.set();return original(states)
    monkeypatch.setattr(report_rules,'_all',interrupted)
    r=report();r['Network']={'HTTP':[{'HTTPStatus':200}]}
    rules=[{'name':f'http-{i}','kind':'http-status','status':200} for i in range(count)]
    with scope(stop),pytest.raises(Cancelled):report_rules.evaluate(r,rules)
    assert len(calls)==1

@pytest.mark.parametrize("actual,endpoint",[("TCP",""),("UDP","https://other.example/dns-query")])
def test_matrix_provenance_separates_different_paths(tmp_path,actual,endpoint):
    from agent_matrix import latest_matrix
    from observability import Store
    s=Store(tmp_path/"matrix.db")
    for name,ip,t,e in [("a","192.0.2.1","UDP",""),("b","192.0.2.2",actual,endpoint)]:
        r={"Summary":{"Domain":"example.org","Queries":1,"Successful":1,"UniqueIPs":1},"Queries":[{"DNS":"192.0.2.53","Type":"A","Transport":"UDP","ActualTransport":t,"Endpoint":e,"Status":"OK","Records":{"%s"%ip:60}}]}
        s.put(r,agent=name,profile="default")
    row=latest_matrix(s,"example.org","default")["Rows"][0]
    assert row["Status"]=="INCONCLUSIVE" and row["MatchedAgents"]==0 and row["Partial"]

@pytest.mark.parametrize("same",[True,False])
def test_matrix_provenance_compares_matching_paths(tmp_path,same):
    from agent_matrix import latest_matrix
    from observability import Store
    s=Store(tmp_path/"matrix.db")
    for name,ip in [("a","192.0.2.1"),("b","192.0.2.1" if same else "192.0.2.2")]:
        s.put({"Summary":{"Domain":"example.org","Queries":1,"Successful":1,"UniqueIPs":1},"Queries":[{"DNS":"192.0.2.53","Type":"A","Transport":"UDP","ActualTransport":"TCP","Status":"OK","Records":{ip:60}}]},agent=name,profile="default")
    row=latest_matrix(s,"example.org","default")["Rows"][0]
    assert row["Status"]==("SAME" if same else "DIFFERENT")
    assert row["MatchedAgents"]==2 and row["ProvenanceGroups"][0]["ActualTransport"]=="TCP"

@pytest.mark.parametrize("bad",[123,{},["TCP"],"x"*65])
def test_matrix_invalid_provenance_is_ambiguous(tmp_path,bad):
    from agent_matrix import latest_matrix
    from observability import Store
    s=Store(tmp_path/"matrix.db")
    r={"Summary":{"Domain":"example.org","Queries":1,"Successful":1,"UniqueIPs":1},"Queries":[{"DNS":"192.0.2.53","Type":"A","Transport":"UDP","ActualTransport":bad,"Status":"OK","Records":{"192.0.2.1":60}}]}
    s.put(r,agent="a",profile="default")
    row=latest_matrix(s,"example.org","default")["Rows"][0]
    assert row["Status"]=="INCONCLUSIVE" and row["Comparable"]==0


def test_report_compare_context_change_even_if_answers_same():
    from observability import compare_reports
    a,b=report(),report()
    a['Queries'][0]['ActualTransport']='UDP';b['Queries'][0]['ActualTransport']='TCP'
    result=compare_reports(a,b)
    assert result['Changes']==[] and result['Comparable']==0 and result['Partial']
    assert len(result['ContextChanges'])==1 and result['LatencyChanges']==[]


def test_report_compare_unknown_not_same():
    from observability import compare_reports
    a,b=report(status='TIMEOUT'),report(status='TIMEOUT')
    result=compare_reports(a,b)
    assert result['Common']==1 and result['Comparable']==0 and result['Partial'] and len(result['UnknownComparisons'])==1


@pytest.mark.parametrize('key,value',[('Queries',2),('Successful',0),('UniqueIPs',2),('Queries',True)])
def test_report_compare_inconsistent_counters(key,value):
    from observability import compare_reports
    a=report();a['Summary'][key]=value
    with pytest.raises(ValueError,match='Сводка'):compare_reports(a,report())


def test_report_compare_missing_measurement_coverage():
    from observability import compare_reports
    a,b=report(),report();b['Queries'][0]['DNS']='1.1.1.1'
    result=compare_reports(a,b)
    assert result['Partial'] and len(result['OnlyLeft'])==len(result['OnlyRight'])==1


def test_report_compare_confirmed_total():
    from observability import compare_reports
    result=compare_reports(report(),report('192.0.2.2'))
    assert result['Comparable']==1 and result['ConfirmedIPChanges']==1 and not result['Partial']


def test_report_compare_cancel_before_validation():
    import threading
    from cancellation import scope,Cancelled
    from observability import compare_reports
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):compare_reports(None,None)


@pytest.mark.parametrize('url',['https://example.org/a/../b','https://example.org/a/%2e%2e/b','https://example.org/a%5cb','https://example.org/a%0ab','https://example.org/a%252e','https://example.org/'+'x'*2048])
def test_collector_url_ambiguous_path_rejected(url):
    from observability import collector_address
    with pytest.raises(ValueError):collector_address(url)


def test_collector_url_keeps_base_prefix():
    from observability import collector_address
    assert collector_address('https://example.org/dns-checker/')=='https://example.org/dns-checker'
    assert collector_address('http://[::1]:8080/')=='http://[::1]:8080'


@pytest.mark.parametrize('ack',[False,True])
def test_collector_cancellation_at_http_headers(monkeypatch,ack):
    import threading,httpx,observability
    from cancellation import scope,Cancelled
    stop=threading.Event()
    def respond(request):
        stop.set()
        return httpx.Response(200,json={'status':'stored','id':'test'})
    real=httpx.Client
    monkeypatch.setattr(observability.httpx,'Client',lambda **kw:real(transport=httpx.MockTransport(respond),**kw))
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','token')
    cfg={'CollectorURL':'https://example.org','NetworkTimeout':1,'AgentName':'local','NetworkProfile':'default'}
    with scope(stop),pytest.raises(Cancelled):observability.agent_send(cfg,report(),'test',require_ack=ack)
