"""Регрессии 20.1–21.0."""
import pytest


def test_single_zone_question_and_alias():
    import dns.name,dns.rrset,dns.rdatatype as rd
    from test_v12 import signed_fixture
    from dnssec_lab import validate
    zone,responses,sign,add,_=signed_fixture();name=dns.name.from_text('www.example.')
    ds=responses[zone,rd.DS].answer[0][0].to_text()
    response=add(dns.rrset.from_text(name,60,'IN','A','192.0.2.1'),zone)
    run=lambda:validate(str(zone),ds,str(name),'A',responses[zone,rd.DNSKEY],response)
    assert run()['Status']=='VALID'
    response.question[0].name=zone
    assert run()['Status']=='INCONCLUSIVE'
    response.question[0].name=name
    response.answer.append(dns.rrset.from_text(name,60,'IN','CNAME','other.example.'))
    assert run()['Status']=='INCONCLUSIVE'


def test_empty_signed_rrset():
    import dns.message,dns.name,dns.rrset,dns.rdatatype as rd
    from dnssec_lab import get_set
    name=dns.name.from_text('empty.example.')
    r=dns.message.make_response(dns.message.make_query(name,'A'))
    r.answer.append(dns.rrset.RRset(name,1,rd.A))
    with pytest.raises(ValueError,match='непустого'):get_set(r,name,rd.A)


def test_anchor_scalar_attributes(tmp_path):
    import hashlib
    from root_anchors import load
    p=tmp_path/'anchor.xml'
    xml='<TrustAnchor><Zone>.</Zone><KeyDigest validFrom="2020-01-01T00:00:00Z"><KeyTag invalid="1">123</KeyTag><Algorithm>13</Algorithm><DigestType>2</DigestType><Digest>'+'ab'*32+'</Digest></KeyDigest></TrustAnchor>'
    p.write_text(xml)
    with pytest.raises(ValueError,match='KeyDigest'):load(p,hashlib.sha256(p.read_bytes()).hexdigest())
    p.write_text(xml.replace(' invalid="1"',''))
    assert len(load(p,hashlib.sha256(p.read_bytes()).hexdigest()))==1


def test_anchor_compression(tmp_path,monkeypatch):
    import zipfile,root_anchors
    from anchor_update import review
    p=tmp_path/'keys.zip'
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('Проверка CMS после недопустимого сжатия'))
    with zipfile.ZipFile(p,'w',compression=zipfile.ZIP_BZIP2) as z:
        z.writestr('root-anchors.xml','xml');z.writestr('root-anchors.p7s','sig')
    with pytest.raises(ValueError,match='сжатие'):review(p,'ca','pin')


def test_ddr_empty_question():
    import dns.message,dns.rcode
    from types import SimpleNamespace
    from ddr import probe
    def exchange(_,q,*a):
        r=dns.message.make_response(q);r.set_rcode(dns.rcode.FORMERR);r.question.clear();return r,'UDP',1
    engine=SimpleNamespace(exchange=exchange,load_dns=lambda:None)
    result=probe({'DnsTimeoutSeconds':1},engine,'SYSTEM')
    assert result['Status']=='INCONCLUSIVE' and result['Error']=='ValueError'


def test_archive_duplicate_version(tmp_path):
    import zipfile
    from release_verify import verify
    p=tmp_path/'archive.zip'
    with zipfile.ZipFile(p,'w') as z:
        for n,t in [('check_dns.py',"VERSION = '20.6.0'\nVERSION = '0.0.1'"),('pyproject.toml','version = "20.6.0"'),('config.json','{}'),('README.md','readme')]:z.writestr('dns-checker/'+n,t)
    with pytest.raises(ValueError,match='версий'):verify(p)


def test_full_rules_ip_coverage():
    from test_v6 import report
    from report_rules import evaluate
    r=report();r['Queries'][0]['Records']['192.0.2.2']=30;r['Summary']['UniqueIPs']=2
    r['UniqueIPs']=[{'IP':'192.0.2.1','Ping':'OK'}];r['Ports']=[{'IP':'192.0.2.1','Port':443,'Status':'OPEN'}]
    rules=[{'name':'i','kind':'icmp-positive'},{'name':'t','kind':'tcp-open','port':443}]
    assert evaluate(r,rules)['Status']=='UNKNOWN'
    r['UniqueIPs'].append({'IP':'192.0.2.2','Ping':'OK'});r['Ports'].append({'IP':'192.0.2.2','Port':443,'Status':'OPEN'})
    assert evaluate(r,rules)['Status']=='PASS'


def test_audit_invalid_timestamp(tmp_path):
    from observability import Store
    from database_tools import audit
    from test_v6 import report
    store=Store(tmp_path/'db');ident=store.put(report())
    assert audit(store.path)['Status']=='OK'
    with store.connect() as c:c.execute('UPDATE runs SET received=? WHERE id=?',('2026-01-01T00:00:00',ident))
    assert audit(store.path)['Examples']==[ident]


def test_snapshot_schema_and_addresses(tmp_path):
    import json
    from network_snapshot import load
    p=tmp_path/'snapshot.json';net={'Interfaces':[{'Name':'eth0','Up':True,'Addresses':['not-an-ip']}],'DefaultRoutes':[],'SystemDNS':[]}
    p.write_text(json.dumps({'Schema':1,'Network':net}))
    with pytest.raises(ValueError):load(p)
    net['Interfaces'][0]['Addresses']=['192.0.2.1']
    p.write_text(json.dumps({'Schema':True,'Network':net}))
    with pytest.raises(ValueError):load(p)
    p.write_text(json.dumps({'Schema':1,'Network':net}));assert load(p)['Schema']==1


def test_heartbeat_threshold_before_rounding(tmp_path):
    import datetime as dt
    from observability import Store
    from agent_health import inventory
    store=Store(tmp_path/'db');now=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)
    with store.connect() as c:c.execute('INSERT INTO agent_heartbeat VALUES (?,?)',('pc',(now-dt.timedelta(seconds=180.01)).isoformat()))
    row=inventory(store,threshold=180,now=now)['Agents'][0]
    assert row['HeartbeatAgeSeconds']==180.0 and row['HeartbeatStatus']=='STALE'
