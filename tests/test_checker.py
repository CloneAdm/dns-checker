import contextlib
import io
import json
import tempfile
import socket
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import check_dns as d
import dns.message, dns.rrset, dns.rcode, dns.flags, dns.exception

def answer(q, addr='192.0.2.10'):
    r=dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text(q.question[0].name,60,'IN','CNAME','target.example.com.'))
    r.answer.append(dns.rrset.from_text('target.example.com.',42,'IN','A',addr))
    r.answer.append(dns.rrset.from_text('unrelated.example.com.',60,'IN','A','192.0.2.99'))
    return r

def cfg_args(*args):
    return d.parse_args(['--config',str(d.ROOT/'config.json'),*args])

class Tests(unittest.TestCase):
    def test_catalog_and_defaults(self):
        cfg,rs,_=cfg_args('--group','RU','--count','5'); self.assertEqual(len(rs),13); self.assertEqual(cfg['Count'],5)
        self.assertEqual(len(cfg_args()[1]),40)
    def test_overlay_and_cli_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'local.json'; path.write_text(json.dumps({'Domain':'test.example.com','Count':7}))
            cfg,rs,_=d.parse_args(['--config',str(path),'--count','4']); self.assertEqual(cfg['Count'],4); self.assertEqual(cfg['Domain'],'test.example.com'); self.assertEqual(len(rs),40)
    def test_custom_and_modes(self):
        cfg,rs,_=cfg_args('--group','Custom','--server','8.8.8.8,1.1.1.1','--server','8.8.8.8','--transport','All','--type','Both'); self.assertEqual(len(rs),2); self.assertEqual(len(list(d.jobs_for(cfg,rs))),16)
    def test_invalid_ports(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): cfg_args('--ports','70000')
    def test_invalid_domain(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): cfg_args('--domain','https://example.com')
    def test_cname_and_unrelated_record(self):
        q=dns.message.make_query('example.com.','A'); r=answer(q)
        self.assertEqual(d.extract_response(d.load_dns(),r,'A','example.com'),('OK',{'192.0.2.10':42},['target.example.com.']))
        r.set_rcode(dns.rcode.NXDOMAIN); self.assertEqual(d.extract_response(d.load_dns(),r,'A','example.com')[0:2],('NXDOMAIN',{}))
    def test_truncated(self):
        q=dns.message.make_query('example.com.','A'); r=answer(q); r.flags|=dns.flags.TC
        self.assertEqual(d.extract_response(d.load_dns(),r,'A','example.com')[0:2],('TRUNCATED',{}))
    def test_timeout(self):
        cfg,rs,_=cfg_args('--group','Custom','--server','8.8.8.8','--dns-tries','2')
        with patch.object(d,'exchange',side_effect=dns.exception.Timeout) as ex:
            q=d.query(cfg,rs[0],'A','UDP')
        self.assertEqual(q['Status'],'TIMEOUT'); self.assertEqual(q['Attempts'],2); self.assertEqual(ex.call_count,2)
    def test_unsupported(self):
        cfg,rs,_=cfg_args('--group','Custom','--server','192.0.2.1')
        self.assertEqual(d.query(cfg,rs[0],'A','DoH')['Status'],'UNSUPPORTED')
    def test_tls_verification(self):
        cfg,rs,_=cfg_args('--group','Custom','--server','8.8.8.8'); q=dns.message.make_query('example.com.','A')
        with patch('dns.query.https',return_value=answer(q)) as m:
            d.exchange(d.load_dns(),q,rs[0],'DoH',3,cfg); self.assertTrue(m.call_args.kwargs['verify']); self.assertEqual(m.call_args.kwargs['bootstrap_address'],'8.8.8.8')
        with patch('dns.query.tls',return_value=answer(q)) as m:
            d.exchange(d.load_dns(),q,rs[0],'DoT',3,cfg); self.assertTrue(m.call_args.kwargs['verify']); self.assertEqual(m.call_args.kwargs['server_hostname'],'dns.google')
    def test_parallel_order(self):
        self.assertEqual(d.parallel([(3,),(1,),(2,)],lambda x:x,3,lambda *a:None),[3,1,2])
    def test_transport_comparison(self):
        base=dict(DNS='8.8.8.8',Type='A',Status='OK',Records={'192.0.2.1':30})
        a=dict(base,Transport='UDP'); b=dict(base,Transport='DoH',Records={'192.0.2.1':50}); self.assertEqual(d.compare_transports([a,b])[0]['Status'],'SAME')
        b['Records']={'192.0.2.2':50}; self.assertEqual(d.compare_transports([a,b])[0]['Status'],'DIFFERENT')
        b['Status']='TIMEOUT'; self.assertEqual(d.compare_transports([a,b])[0]['Status'],'INCONCLUSIVE')
    def test_reports_history_ping_and_ports_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            args=['--config',str(d.ROOT/'config.json'),'--group','Custom','--server','8.8.8.8,1.1.1.1','--output-dir',tmp,'--ports','443','--expected-ip','192.0.2.10','--exit-on-mismatch']
            def fake(dns,q,r,transport,timeout,cfg): return answer(q),r['DNS'],'UDP'
            with patch.object(d,'exchange',side_effect=fake),patch.object(d,'ping_ip',return_value=dict(Ping='OK',RTT_ms=2,Loss_pct=0)) as ping,patch.object(d,'tcp_check',return_value=dict(IP='192.0.2.10',Port=443,Status='OPEN',Connect_ms=1.0)) as tcp,contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(d.main(args),0)
            self.assertEqual(ping.call_count,1); self.assertEqual(tcp.call_count,1); self.assertEqual(len(list(Path(tmp).iterdir())),4)
            r=json.loads(next(Path(tmp).glob('*.json')).read_text(encoding='utf-8')); self.assertEqual(r['Summary']['UniqueIPs'],1); self.assertEqual(r['Results'][0]['Expected'],'MATCH')
            def changed(dns,q,r,transport,timeout,cfg): return answer(q,'192.0.2.11'),r['DNS'],'UDP'
            with patch.object(d,'exchange',side_effect=changed),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(d.main([x for x in args if x not in ('--ports','443')]+['--no-ping']),3)
            r=json.loads(sorted(Path(tmp).glob('*.json'))[-1].read_text(encoding='utf-8')); self.assertEqual(r['Summary']['HistoryChanges'],2); self.assertEqual(r['Summary']['ExpectedMismatches'],2)
    def test_csv_formula_safety(self): self.assertEqual(d.safe_csv('=1+1'),"'=1+1")
    def test_html_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            report=dict(Summary={'Domain':'<script>'},Results=[],UniqueIPs=[],Ranking=[],Ports=[],TransportComparison=[],Changes=[],Html=True)
            base=d.write_reports(Path(tmp),report); s=base.with_suffix('.html').read_text(encoding='utf-8'); self.assertIn('&lt;script&gt;',s); self.assertNotIn('<script>',s)
    def test_udp_loopback_integration(self):
        sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        try:
            sock.bind(('127.0.0.1',0)); sock.settimeout(3)
        except OSError as exc:
            sock.close(); self.skipTest(f'loopback unavailable: {exc}')
        port=sock.getsockname()[1]
        def server():
            with sock:
                try:
                    data,peer=sock.recvfrom(4096); q=dns.message.from_wire(data)
                    sock.sendto(answer(q).to_wire(),peer)
                except OSError: pass
        thread=threading.Thread(target=server,daemon=True); thread.start()
        cfg,rs,_=cfg_args('--group','Custom','--server','127.0.0.1','--no-ping'); cfg['Port']=port
        try:
            q=d.query(cfg,rs[0],'A','UDP'); self.assertEqual(q['Status'],'OK'); self.assertEqual(q['Records'],{'192.0.2.10':42})
        finally: thread.join(4)
    def test_exit_no_answer(self):
        with patch.object(d,'exchange',side_effect=dns.exception.Timeout),contextlib.redirect_stdout(io.StringIO()): self.assertEqual(d.main(['--config',str(d.ROOT/'config.json'),'--group','Custom','--server','8.8.8.8','--no-save']),1)

if __name__=='__main__': unittest.main()
