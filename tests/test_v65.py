"""Регрессии расширенной лаборатории и устойчивой очереди доставки."""
import json
import threading
from unittest.mock import patch
import httpx
import dns.message
import dns.rrset
import pytest
import check_dns as d
import network_lab as lab
import observability as obs
import suite
from test_v6 import config, report


@pytest.mark.parametrize('kind,value',[('MX','10 mail.example.com.'),('TXT','"hello world"'),('SOA','ns.example.com. admin.example.com. 1 2 3 4 5'),('NS','ns.example.com.'),('HTTPS','1 . alpn="h2"'),('PTR','host.example.com.'),('CAA','0 issue "example.com"'),('CNAME','other.example.com.')])
def test_extended_records(kind,value):
    name='example.com'; q=dns.message.make_query(name,kind); resp=dns.message.make_response(q)
    resp.answer.append(dns.rrset.from_text(name+'.',30,'IN',kind,value))
    resp.answer.append(dns.rrset.from_text('unrelated.example.',50,'IN',kind,value))
    status,records,aliases=d.extract_response(d.load_dns(),resp,kind,name)
    assert status=='OK' and len(records)==1 and list(records.values())==[30]
    assert next(iter(records))==resp.answer[0][0].to_text()


def test_record_lab_reverse_and_isolation():
    assert lab.record_name('192.0.2.1',['PTR'])=='1.2.0.192.in-addr.arpa.'
    assert lab.record_name('2001:db8::1',['PTR']).endswith('.ip6.arpa.')
    with pytest.raises(ValueError):lab.record_name('192.0.2.1',['MX'])
    with pytest.raises(ValueError):lab.record_name('https://example.com',['TXT'])
    with pytest.raises(ValueError):lab.record_types('AXFR')
    c=config(); old=c['Domain']; q=dict(Records={'mail.example.com.':20},Status='OK',Type='MX',DNS_ms=1)
    with patch.object(d,'query',return_value=q) as run:
        r=lab.records(c,d,'other.example','MX','127.0.0.1')
        assert run.call_args.args[0]['Domain']=='other.example' and r['Results']==[q]
    assert c['Domain']==old
    assert 'mail.example.com.' in '\n'.join(lab.result_lines('DNS',r,d))


def test_mtu_flags_and_classification():
    assert '-f' in lab.mtu_command('127.0.0.1',1472,1000,'win32')
    assert '-D' in lab.mtu_command('127.0.0.1',1472,1000,'darwin')
    assert '-M' in lab.mtu_command('127.0.0.1',1472,1000,'linux')
    assert lab.classify_ping(0,'Reply from 192.0.2.1: Destination host unreachable.','win32')=='NO_REPLY'
    assert lab.classify_ping(0,'Reply from 192.0.2.1: bytes=32 time<1ms TTL=64','win32')=='OK'
    assert lab.classify_ping(1,'Frag needed and DF set','linux')=='FRAGMENTATION'
    assert lab.classify_ping(1,'Request timed out.','win32')=='NO_REPLY'
    assert lab.sizes('1200,1472')==[32,1200,1472]
    with pytest.raises(ValueError):lab.sizes('99999')


def test_mtu_lower_bound_not_false_exact():
    import subprocess
    c=config(); result=[subprocess.CompletedProcess([],0,'40 bytes from 127.0.0.1',''),subprocess.CompletedProcess([],0,'1208 bytes from 127.0.0.1',''),subprocess.CompletedProcess([],1,'','')]
    with patch('network_lab.shutil.which',return_value='/ping'),patch('network_lab.sys.platform','linux'),patch('network_lab.subprocess.run',side_effect=result):
        r=lab.mtu(c,'127.0.0.1',[1200,1472]);assert r['LowerBoundBytes']==1228 and r['FragmentationAtBytes'] is None
    stop=threading.Event();stop.set()
    with patch('network_lab.shutil.which',return_value='/ping'):
        assert lab.mtu(c,'127.0.0.1',[1472],stop)['Status']=='CANCELLED'


def test_loopback_is_not_proof():
    c=config()
    with patch.object(d,'tcp_check',side_effect=[{'Status':'OPEN'},{'Status':'TIMEOUT'}]):
        assert lab.loopback(c,d,'192.168.1.10','8.8.8.8',443)['Status']=='POSSIBLE_LOOPBACK_ISSUE'
    with patch.object(d,'tcp_check',side_effect=[{'Status':'REFUSED'},{'Status':'OPEN'}]):
        assert lab.loopback(c,d,'192.168.1.10','8.8.8.8',443)['Status']=='INCONCLUSIVE'
    with pytest.raises(ValueError):lab.loopback(c,d,'192.168.1.10','100.64.1.2',443)


def test_outbox_retention_and_scope(tmp_path,monkeypatch):
    db=obs.Store(tmp_path/'db.sqlite3');c=config('--collector','https://collector.example','--agent-name','pc');monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret')
    id=db.put(report(),'pc','vpn',collector=c['CollectorURL']);other=db.put(report(),'other','vpn',collector=c['CollectorURL'])
    third=db.put(report(),'pc','vpn',collector='https://other.example')
    with db.connect() as conn:conn.execute("UPDATE runs SET received='2000-01-01T00:00:00+00:00'")
    assert db.prune(1)==0 and db.pending()['Pending']==3
    with patch('observability.agent_send',side_effect=OSError('private details')) as send:
        result=db.deliver(c);assert result['Pending']==3 and result['Attempts'][0]['ID']==id
        assert send.call_args.args[0]['NetworkProfile']=='vpn' and send.call_count==1
    assert 'private details' not in json.dumps(db.pending()) and 'secret' not in json.dumps(db.pending())
    with patch('observability.agent_send') as send:
        assert db.deliver(c)['Attempts']==[]
        assert db.deliver(c,force=True)['Pending']==2
        assert send.call_args.args[2]==id
    assert db.get(other) and db.get(third) and db.get(id)
    assert db.prune(1)==1 and db.pending()['Pending']==2
    assert 'dns_checker_outbox_pending 2' in db.metrics()


def test_outbox_ack_and_idempotent(tmp_path,monkeypatch):
    db=obs.Store(tmp_path/'db.sqlite3');c=config('--collector','https://collector.example');monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret')
    id=db.put(report(),collector=c['CollectorURL']);sent=[]; real=httpx.Client
    def handler(req):
        data=json.loads(req.content);sent.append(data)
        return httpx.Response(200,json={'id':data['id'] if len(sent)>1 else 'wrong','status':'stored'})
    with patch('observability.httpx.Client',side_effect=lambda *a,**kw:real(transport=httpx.MockTransport(handler))):
        assert db.deliver(c)['Pending']==1
        assert db.deliver(c,force=True)['Pending']==0
    assert sent[0]==sent[1] and sent[0]['id']==id


def test_suite_queues_before_delivery(tmp_path,monkeypatch):
    c=config('--collector','https://collector.example','--database',str(tmp_path/'db.sqlite3'));monkeypatch.delenv('DNS_CHECKER_AGENT_TOKEN',raising=False)
    suite.enrich(c,report(),lambda *_:None)
    db=obs.Store(c['Database']);assert db.pending()['Pending']==1
    assert len(db.list())==1


def test_cli_and_menu(tmp_path):
    c,_,_=d.parse_args(['--records','MX,TXT','--record-name','example.com','--lab-resolver','1.1.1.1']);assert c['LabAction']=='records'
    c,_,_=d.parse_args(['--mtu-ip','127.0.0.1','--mtu-sizes','32,1472']);assert c['LabAction']=='mtu'
    import dashboard,lab_ui
    for k in ('records_test','mtu_test','loopback_test','outbox_test'):
        assert k in lab_ui.ACTIONS and k in dict(dashboard.MENU)


def test_live_udp_extended_records():
    import socket
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',0));sock.settimeout(3);port=sock.getsockname()[1]
        def server():
            data,peer=sock.recvfrom(4096);q=dns.message.from_wire(data);response=dns.message.make_response(q)
            response.answer.append(dns.rrset.from_text(q.question[0].name,42,'IN','TXT','"test-record"'))
            sock.sendto(response.to_wire(),peer)
        thread=threading.Thread(target=server,daemon=True);thread.start()
        c=config();c['Resolvers']=[dict(Name='Local',DNS='127.0.0.1',Group='Custom',Port=port)];r=lab.records(c,d,'example.com','TXT','127.0.0.1','UDP');thread.join(3)
        assert r['Results'][0]['Records']=={'"test-record"':42}
