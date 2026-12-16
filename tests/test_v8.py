"""Регрессии новых инструментов: криптография и локальные соединения без внешних сервисов."""
import json
import threading
import socket
import pytest
import dns.message
import dns.rrset
import check_dns as d
from test_v6 import config, report


def test_chain_signed_root_to_child():
    import dns.dnssec as sec
    import dns.name
    from trust_chain import chain
    if not sec._have_pyca:pytest.skip('Нет backend DNSSEC')
    from cryptography.hazmat.primitives.asymmetric import ec
    root=dns.name.root; tld=dns.name.from_text('test.'); zone=dns.name.from_text('example.test.')
    name=dns.name.from_text('www.example.test.'); keys={}; responses={}
    for z in (root,tld,zone):
        private=ec.generate_private_key(ec.SECP256R1());pub=sec.make_dnskey(private.public_key(),'ECDSAP256SHA256',flags=257);keys[z]=(private,pub)
    def sign(rr,z):
        q=dns.message.make_query(rr.name,rr.rdtype);r=dns.message.make_response(q);k,p=keys[z]
        sig=sec.sign(rr,k,z,p,lifetime=600);r.answer.extend([rr,dns.rrset.from_rdata(rr.name,60,sig)]);responses[(rr.name,rr.rdtype)]=r;return r
    for z in keys:sign(dns.rrset.from_rdata(z,60,keys[z][1]),z)
    for z,parent in ((tld,root),(zone,tld)):sign(dns.rrset.from_rdata(z,60,sec.make_ds(z,keys[z][1],'SHA256')),parent)
    r=sign(dns.rrset.from_text(name,60,'IN','A','192.0.2.1'),zone)
    anchor=sec.make_ds(root,keys[root][1],'SHA256').to_text()
    result=chain(lambda n,k:responses[(n,k)],name.to_text(),'A',[anchor]);assert result['Status']=='VALID' and [s['Zone'] for s in result['Steps']]==['.','test.','example.test.']
    r.answer[0]=dns.rrset.from_text(name,60,'IN','A','192.0.2.2')
    assert chain(lambda n,k:responses[(n,k)],name.to_text(),'A',[anchor])['Status']=='INVALID_SIGNATURE'
    bad=sec.make_ds(root,keys[zone][1],'SHA256').to_text()
    assert chain(lambda n,k:responses[(n,k)],name.to_text(),'A',[bad])['Status']=='INVALID_SIGNATURE'


def test_ddr_candidates():
    import ddr
    q=dns.message.make_query('_dns.resolver.arpa.','SVCB');r=dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text('_dns.resolver.arpa.',60,'IN','SVCB','1 dns.example. alpn=h2 port=8443 dohpath=/dns-query{?dns} ipv4hint=192.0.2.1','2 dns.example. mandatory=key65400 key65400=\\# alpn=dot'))
    result=ddr.candidates(r);assert result['Candidates'][0]['Status']=='UNVERIFIED' and result['Candidates'][0]['Port']==8443
    assert result['Candidates'][1]['Status']=='UNSUPPORTED'
    assert ddr.candidates(dns.message.make_response(q))['Status']=='NOT_OBSERVED'


def test_tcp_observer():
    import leak_tcp,leak_lab,dns.query
    zone='probe.example.com';nonce='ab'*16
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    ready=threading.Event();stop=threading.Event();out=[]
    t=threading.Thread(target=lambda:out.append(leak_tcp.observe(zone,nonce,port=port,seconds=3,ready=lambda _:ready.set(),stop=stop)),daemon=True);t.start()
    try:
        assert ready.wait(2)
        q=dns.message.make_query(leak_lab.challenge(zone,nonce),'A');r=dns.query.tcp(q,'127.0.0.1',port=port,timeout=2)
        assert q.is_response(r)
    finally:stop.set();t.join(4)
    assert out[0]['Observations'][0]['Transport']=='TCP'
    with pytest.raises(ValueError):leak_tcp.observe(zone,nonce,listen='0.0.0.0')


def test_route_comparison():
    import route_history as route
    a={'IP':'192.0.2.5','Tool':'tracert','Output':'  1    <1 ms  2 ms  1 ms  192.168.1.1\n  2   * * *\n  3    20 ms  192.0.2.5'}
    b={**a,'Output':'1 3 ms 192.168.1.2\n2 10 ms 198.51.100.1\n3 21 ms 192.0.2.5'}
    assert route.hops(a)[0]['RTT_ms']==[2.,1.]
    result=route.compare(a,b);assert result['Status']=='DIFFERENT' and result['UnobservedHops']==[2]
    assert route.compare(a,{**b,'Tool':'mtr'})['Status']=='INCOMPARABLE'
    m={'Tool':'mtr','Output':json.dumps({'report':{'hubs':[{'count':1,'host':'192.0.2.1','Loss%':20,'Avg':12.5}]}})}
    assert route.hops(m)==[{'Hop':1,'IPs':['192.0.2.1'],'RTT_ms':[12.5],'Loss_pct':20}]


def test_scheduler_no_overlap(tmp_path):
    import scheduler
    path=tmp_path/'jobs.json';jobs=[{'name':'a','domain':'example.com','interval':30},{'name':'b','domain':'example.net','interval':60}];path.write_text(json.dumps(jobs))
    jobs=scheduler.load(path,d);seen=[];events=[]
    result=scheduler.run(jobs,lambda j:seen.append(j['name']),emit=events.append)
    assert seen==['a','b'] and result['Cycles']=={'a':1,'b':1} and len(events)==2
    path.write_text(json.dumps([{'name':'a','domain':'example.com','interval':1}]))
    with pytest.raises(ValueError):scheduler.load(path,d)
    stop=threading.Event();stop.set();assert scheduler.run(jobs,lambda j:pytest.fail('запуск'),0,stop)['Cancelled']


def test_scheduler_store(tmp_path,monkeypatch):
    import scheduler,tools_cli,observability
    r=report();row=r['Queries'][0];monkeypatch.setattr(tools_cli,'batch',lambda *args:{'Domains':[{'Queries':[row],'Successful':1}]})
    store=observability.Store(tmp_path/'db');cfg=config();job={'name':'job','domain':'example.com','group':'Global','type':'A','transport':'Auto'}
    result=scheduler.execute_dns(cfg,d,job,store);assert store.list()[0]['profile']=='job' and store.get(result['ID'])['Summary']['UniqueIPs']==1


def test_webhook_signing(monkeypatch):
    import webhook,hmac,hashlib
    secret='s'*32;monkeypatch.setenv('DNS_CHECKER_WEBHOOK_SECRET',secret);monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','https://example.test/notify')
    class Client:
        def __init__(self,**kw):assert not kw['follow_redirects'] and not kw['trust_env']
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def post(self,url,content,headers):
            assert b'example' not in content and b'192.' not in content
            expected=hmac.new(secret.encode(),headers['X-DNS-Checker-Timestamp'].encode()+b'.'+content,hashlib.sha256).hexdigest()
            assert headers['X-DNS-Checker-Signature']=='sha256='+expected
            return type('R',(),{'raise_for_status':lambda self:None})()
    cfg={**config(),'Webhook':True};r=report();assert not webhook.send(cfg,r,None,Client)
    assert webhook.send(cfg,r,{'Changes':[{'ConfirmedIPChange':True}]},Client)
    monkeypatch.setenv('DNS_CHECKER_WEBHOOK_URL','http://example.test');
    with pytest.raises(ValueError):webhook.send(cfg,r,{'Changes':[{'ConfirmedIPChange':True}]},Client)


def test_grafana_and_queue_metric(tmp_path):
    import observability
    store=observability.Store(tmp_path/'db');assert 'dns_checker_outbox_oldest_timestamp_seconds 0' in store.metrics()
    store.put(report(),collector='https://collector.example');assert 'dns_checker_outbox_pending 1' in store.metrics()
    data=json.loads((d.ROOT/'grafana/dashboard.json').read_text(encoding='utf-8'));assert {p['id'] for p in data['panels']}==set(range(1,10))
    expressions={t['expr'] for p in data['panels'] for t in p['targets']}
    assert {'dns_checker_webhook_pending','dns_checker_telegram_pending','dns_checker_agents_heartbeat_seen'} <= expressions
    assert 'dns_checker_telegram_pending 0' in store.metrics()


def test_router_import(tmp_path):
    import router_import,observability
    path=tmp_path/'router.tsv';path.write_text('Group\tDNS\tProvider\tType\tStatus\tIPs\nRU\t1.1.1.1\tDNS\tA\tOK\t192.0.2.1\n\nIP\tPing\tLoss\n192.0.2.1\tOK\t0%\n')
    result=router_import.read(path,'example.com',d);assert result['Queries'][0]['Records']=={'192.0.2.1':None} and result['Queries'][0]['DNS_ms'] is None
    store=observability.Store(tmp_path/'db');assert store.get(store.put(result,'router'))['Summary']['Source']=='manual-import'
    path.write_text(path.read_text(encoding='utf-8').replace('192.0.2.1','2001:db8::1'))
    with pytest.raises(ValueError):router_import.read(path,'example.com',d)


def test_ops_route_compare():
    import operations
    r=report();assert operations.routes(r,r)=={'Routes':[],'OnlyLeft':[],'OnlyRight':[]}


def test_scheduler_errors_and_bad_routes():
    import scheduler,operations
    result=scheduler.run([{'name':'a','interval':30}],lambda j:(_ for _ in ()).throw(ValueError('error')))
    assert result['Errors']==1
    r=report();r['Network']={'Routes':[None,{}, {'IP':'192.0.2.1','Tool':'mtr','Output':None}]}
    assert operations.routes(r,r)['Routes'][0]['Status']=='INCONCLUSIVE'

def test_route_comparison_latency_and_target_coverage():
    from route_history import compare
    a={'IP':'192.0.2.5','Tool':'traceroute','Output':'1 192.0.2.1 2 ms 4 ms\n2 192.0.2.5 10 ms'}
    b={**a,'Output':'1 192.0.2.1 6 ms\n2 * * *'}
    result=compare(a,b)
    assert result['Status']=='SAME_OBSERVED' and result['Partial']
    assert result['TargetObservedBefore'] and not result['TargetObservedAfter']
    assert result['LatencyComparisons']==[{'Hop':1,'BeforeMedian_ms':3.0,'AfterMedian_ms':6.0,'Delta_ms':3.0}]


def test_route_comparison_never_compares_latency_across_changed_ips():
    from route_history import compare
    a={'IP':'192.0.2.5','Tool':'traceroute','Output':'1 192.0.2.1 2 ms'}
    b={**a,'Output':'1 192.0.2.2 10 ms'}
    assert compare(a,b)['LatencyComparisons']==[]


def test_route_index_canonical_ipv6_and_duplicate_exclusion():
    from route_history import index_routes
    r={'Network':{'Routes':[{'IP':'2001:0db8::1','Tool':'traceroute6'},{'IP':'2001:db8::1','Tool':'traceroute6'}]}}
    rows,ambiguous,ignored,truncated=index_routes(r)
    assert rows=={} and ambiguous==[('2001:db8::1','traceroute6')] and not ignored and not truncated


def test_ops_route_compare_excludes_ambiguous_pair_on_both_sides():
    from operations import routes
    a=report();b=report()
    x={'IP':'192.0.2.1','Tool':'traceroute','Output':'1 192.0.2.1 1 ms'}
    a['Network']={'Routes':[x,x]};b['Network']={'Routes':[x]}
    result=routes(a,b)
    assert result['Routes']==result['OnlyLeft']==result['OnlyRight']==[]
    assert result['Coverage']['AmbiguousLeft']==[['192.0.2.1','traceroute']]


@pytest.mark.parametrize('bad',[None,{'IP':'bad','Tool':'mtr'},{'IP':'192.0.2.1','Tool':[]}])
def test_route_index_rejects_invalid_metadata(bad):
    from route_history import index_routes
    rows,ambiguous,ignored,truncated=index_routes({'Network':{'Routes':[bad]}})
    assert rows=={} and ambiguous==[] and ignored==1 and not truncated


def test_route_view_marks_excluded_ambiguous_routes():
    from route_view import page
    r=report();x={'IP':'192.0.2.1','Tool':'mtr','Output':'{}'};r['Network']={'Routes':[x,x]}
    assert 'неоднозначные или повреждённые' in page(r)
