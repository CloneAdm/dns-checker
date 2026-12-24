import contextlib
import io
import json
import os
import shutil
import socket
import ssl
import struct
import sys
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import check_dns as d
import advanced as a
import dns.flags, dns.message, dns.rrset, dns.rcode, dns.exception


def config(*args): return d.parse_args(['--config',str(d.ROOT/'config.json'),*args])

def reply(q, kind=None, value=None, aa=False):
    r=dns.message.make_response(q)
    if aa: r.flags|=dns.flags.AA
    if kind: r.answer.append(dns.rrset.from_text(q.question[0].name,60,'IN',kind,value))
    return r

class AdvancedTests(unittest.TestCase):
    def test_full_and_cli(self):
        c,_,_=config('--full','--watch','--watch-rounds','2','--watch-interval','5')
        self.assertTrue(c['Authoritative'] and c['Interception'] and c['Watch']); self.assertEqual(c['Transport'],'All'); self.assertEqual(c['WatchRounds'],2)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): config('--full','--transport','UDP')
    def test_authority_closest_zone_rd_and_aa(self):
        c,_,_=config('--domain','www.example.com','--type','Both','--authoritative')
        c['AuthorityAllowPrivate']=True
        seen=[]
        def exchange(_,q,r,t,timeout,cfg):
            name=q.question[0].name.to_text(); kind=dns.rdatatype.to_text(q.question[0].rdtype)
            if q.flags & dns.flags.RD:
                if name=='example.com.' and kind=='NS': ans=reply(q,'NS','ns.example.com.')
                elif name=='ns.example.com.' and kind=='A': ans=reply(q,'A','127.0.0.1')
                else: ans=reply(q)
            else:
                seen.append((name,kind,r['DNS'])); ans=reply(q,kind,'192.0.2.5' if kind=='A' else '2001:db8::5',aa=(kind=='A'))
            return ans,r['DNS'],t
        with patch.object(d,'exchange',side_effect=exchange): result=a.authority(c,d)
        self.assertEqual(result['Zone'],'example.com.'); self.assertEqual(len(seen),2)
        self.assertEqual([r['Status'] for r in result['Results']],['OK','NOT_AUTHORITATIVE'])
        query=dict(DNS='8.8.8.8',Type='A',Transport='UDP',Status='OK',Records={'192.0.2.5':10})
        self.assertEqual(a.authority_comparison([query],result)[0]['Status'],'SAME')
        query['Records']={'192.0.2.6':10}; self.assertEqual(a.authority_comparison([query],result)[0]['Status'],'DIFFERENT')
        query['Type']='AAAA'; self.assertEqual(a.authority_comparison([query],result)[0]['Status'],'INCONCLUSIVE')
    def test_authority_cname_not_used_as_ip(self):
        c,_,_=config('--domain','www.example.com','--authoritative'); c['AuthorityAllowPrivate']=True
        def exchange(_,q,r,t,timeout,cfg):
            if not q.flags&dns.flags.RD: ans=reply(q,'CNAME','outside.test.',aa=True)
            elif str(q.question[0].name)=='example.com.' and q.question[0].rdtype==dns.rdatatype.NS: ans=reply(q,'NS','ns.example.com.')
            elif str(q.question[0].name)=='ns.example.com.' and q.question[0].rdtype==dns.rdatatype.A: ans=reply(q,'A','127.0.0.1')
            else: ans=reply(q)
            return ans,r['DNS'],t
        with patch.object(d,'exchange',side_effect=exchange): result=a.authority(c,d)
        self.assertEqual(result['Results'][0]['Status'],'CNAME_CHAIN')
        self.assertFalse(result['Results'][0]['Records'])
    def test_authority_failed_bootstrap(self):
        c,_,_=config('--domain','www.example.com','--authoritative')
        with patch.object(d,'exchange',side_effect=dns.exception.Timeout): self.assertEqual(a.authority(c,d)['Status'],'INCONCLUSIVE')
    def test_canary_and_missing_transport_pairs(self):
        c,rs,_=config('--group','Custom','--server','8.8.8.8','--interception'); calls=[]
        def fake(cfg,r,k,t):
            calls.append((cfg['Domain'],t)); invalid=cfg['Domain'].endswith('.invalid'); positive=(not invalid or t=='UDP')
            return dict(DNS=r['DNS'],Provider=r['Name'],Type=k,Transport=t,Status='OK' if positive else 'NXDOMAIN',Records={'192.0.2.1' if t=='UDP' else '192.0.2.2':30} if positive else {},Error='',CNAME=[])
        with patch.object(d,'query',side_effect=fake): result=a.interception(c,rs,[],d)
        self.assertEqual(result['Conclusion'],'ANOMALY'); self.assertTrue(result['Canary'].endswith('.invalid')); self.assertEqual(len(calls),8)
        self.assertTrue(any(s['Reason'].startswith('Plain/secure') for s in result['Signals']))
    def test_canary_failure_inconclusive(self):
        c,rs,_=config('--group','Custom','--server','192.0.2.1')
        with patch.object(d,'exchange',side_effect=dns.exception.Timeout): result=a.interception(c,rs,[],d)
        self.assertEqual(result['Conclusion'],'INCONCLUSIVE')
    def test_monitor_types(self):
        old=dict(DNS='8.8.8.8',Type='A',Transport='UDP',Status='OK',Records={'192.0.2.1':30})
        self.assertFalse(a.monitor_changes([old],[dict(old,Records={'192.0.2.1':15})],d))
        self.assertEqual(a.monitor_changes([old],[dict(old,Records={'192.0.2.2':30})],d)[0]['Event'],'IP_CHANGE')
        self.assertEqual(a.monitor_changes([old],[dict(old,Status='TIMEOUT',Records={})],d)[0]['Event'],'STATUS_CHANGE')
    def test_monitor_rounds_exit_on_change_no_save(self):
        answers=iter(['192.0.2.1','192.0.2.2'])
        def exchange(_,q,r,t,timeout,cfg): return reply(q,'A',next(answers)),r['DNS'],t
        out=io.StringIO()
        with patch.object(d,'exchange',side_effect=exchange),patch.object(d.time,'sleep') as sleep,contextlib.redirect_stdout(out):
            code=d.main(['--config',str(d.ROOT/'config.json'),'--group','Custom','--server','192.0.2.1','--watch','--watch-rounds','3','--watch-interval','5','--no-save','--no-history','--no-ping','--exit-on-change'])
        self.assertEqual(code,4); self.assertEqual(sleep.call_count,1); self.assertIn('IP_CHANGE',out.getvalue())
    def test_charts_real_metrics_and_escape(self):
        chart=a.charts(dict(Queries=[dict(Status='OK')],Ranking=[dict(Provider='<script>',Type='A',Transport='UDP',DNS_ms=12.5)],UniqueIPs=[dict(IP='192.0.2.1',Resolvers=2)],Ports=[dict(Status='OPEN')]))
        self.assertIn('<meter',chart); self.assertIn('12.5',chart); self.assertIn('&lt;script&gt;',chart); self.assertNotIn('<script>',chart)
    def test_tui_menu(self):
        c,rs,_=config('--group','RU'); inputs=iter(['1','new.example.com','2','Global','7','443,80','r','','q']); seen=[]
        with contextlib.redirect_stdout(io.StringIO()): code=a.tui(c,rs,lambda cfg,servers:seen.append((cfg,servers)) or 0,d,read=lambda _:next(inputs))
        self.assertEqual(code,0); self.assertEqual(seen[0][0]['Domain'],'new.example.com'); self.assertEqual(seen[0][0]['Ports'],[443,80]); self.assertEqual(len(seen[0][1]),16)
    def test_tcp_local(self):
        with socket.socket() as s:
            try: s.bind(('127.0.0.1',0)); s.listen()
            except OSError as exc: self.skipTest(str(exc))
            c,_,_=config(); port=s.getsockname()[1]; self.assertEqual(d.tcp_check(c,'127.0.0.1',port)['Status'],'OPEN')
            conn,_=s.accept(); conn.close()
    def test_udp_truncation_tcp_fallback_real(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(('127.0.0.1',0)); port=tcp.getsockname()[1]; tcp.listen(); udp.bind(('127.0.0.1',port)); tcp.settimeout(4); udp.settimeout(4)
            except OSError as exc: self.skipTest(str(exc))
            def serve_udp():
                try:
                    data,peer=udp.recvfrom(4096); q=dns.message.from_wire(data); r=reply(q); r.flags|=dns.flags.TC; udp.sendto(r.to_wire(),peer)
                except OSError: pass
            def serve_tcp():
                try:
                    conn,_=tcp.accept()
                    with conn,conn.makefile('rb') as f:
                        conn.settimeout(4); size=struct.unpack('!H',f.read(2))[0]; q=dns.message.from_wire(f.read(size)); wire=reply(q,'A','192.0.2.49').to_wire(); conn.sendall(struct.pack('!H',len(wire))+wire)
                except OSError: pass
            threads=[threading.Thread(target=fn,daemon=True) for fn in (serve_udp,serve_tcp)]
            for t in threads:t.start()
            c,rs,_=config('--group','Custom','--server','127.0.0.1'); c['Port']=port
            result=d.query(c,rs[0],'A','Auto')
            self.assertEqual(result['ActualTransport'],'TCP'); self.assertEqual(result['Records'],{'192.0.2.49':60})
            for t in threads:t.join(5)
    def test_authority_real_loopback(self):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            try: sock.bind(('127.0.0.1',0)); sock.settimeout(.2)
            except OSError as exc: self.skipTest(str(exc))
            stop=threading.Event(); seen=[]; port=sock.getsockname()[1]
            def serve():
                while not stop.is_set():
                    try:
                        data,peer=sock.recvfrom(4096); q=dns.message.from_wire(data); name=str(q.question[0].name); kind=dns.rdatatype.to_text(q.question[0].rdtype)
                        if not q.flags&dns.flags.RD: seen.append(kind); r=reply(q,'A','192.0.2.77',aa=True)
                        elif name=='example.com.' and kind=='NS': r=reply(q,'NS','ns.example.com.')
                        elif name=='ns.example.com.' and kind=='A': r=reply(q,'A','127.0.0.1')
                        else: r=reply(q)
                        sock.sendto(r.to_wire(),peer)
                    except TimeoutError: continue
                    except OSError: break
            th=threading.Thread(target=serve,daemon=True); th.start()
            try:
                c,_,_=config('--domain','www.example.com','--authority-resolver','127.0.0.1','--authority-transport','Auto','--authoritative')
                c.update(AuthorityAllowPrivate=True,AuthorityPort=port,Port=port)
                result=a.authority(c,d)
                self.assertEqual(result['Zone'],'example.com.'); self.assertEqual(result['Results'][0]['Records'],{'192.0.2.77':60}); self.assertEqual(seen,['A'])
            finally: stop.set(); th.join(2)
    def test_full_reports(self):
        c,rs,_=config('--full','--group','Custom','--server','8.8.8.8','--no-ping')
        with tempfile.TemporaryDirectory() as tmp:
            c['OutputDir']=tmp; c['History']=False
            def exchange(_,q,r,t,timeout,cfg):
                if str(q.question[0].name).endswith('.invalid.'): res=reply(q); res.set_rcode(dns.rcode.NXDOMAIN)
                else: res=reply(q,'A','192.0.2.1')
                return res,r['DNS'],t
            auth=dict(Zone='example.com.',Bootstrap='1.1.1.1',Transport='DoH',Status='INCONCLUSIVE',Nameservers=[],Results=[],Notes=[])
            with patch.object(d,'exchange',side_effect=exchange),patch.object(a,'authority',return_value=auth),contextlib.redirect_stdout(io.StringIO()): self.assertEqual(d.run(c,rs),0)
            report=json.loads(next(Path(tmp).glob('*.json')).read_text(encoding='utf-8')); html=next(Path(tmp).glob('*.html')).read_text(encoding='utf-8')
            self.assertIn('Interception',report); self.assertIn('Authority',report); self.assertIn('<meter',html); self.assertEqual(report['Summary']['Queries'],4)

@unittest.skipUnless(shutil.which('openssl'),'openssl required to generate temporary CA')
class LocalTLS(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); root=Path(self.tmp.name)
        self.cert=str(root/'cert.pem'); self.key=str(root/'key.pem')
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',self.key,'-out',self.cert],check=True,capture_output=True)
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); self.context.load_cert_chain(self.cert,self.key)
    def test_dot_real(self):
        listener=socket.socket(); self.addCleanup(listener.close)
        try: listener.bind(('127.0.0.1',0)); listener.listen(); listener.settimeout(5)
        except OSError as exc: self.skipTest(str(exc))
        port=listener.getsockname()[1]
        def serve():
            try:
                raw,_=listener.accept(); raw.settimeout(4)
                with self.context.wrap_socket(raw,server_side=True) as s:
                    f=s.makefile('rb'); n=struct.unpack('!H',f.read(2))[0]; q=dns.message.from_wire(f.read(n)); wire=reply(q,'A','192.0.2.44').to_wire(); s.sendall(struct.pack('!H',len(wire))+wire); f.close()
            except OSError: pass
        th=threading.Thread(target=serve,daemon=True); th.start()
        c,rs,_=config('--group','Custom','--server','127.0.0.1','--tls-ca-file',self.cert)
        r=dict(rs[0],DoT='localhost',DoTPort=port)
        self.assertEqual(d.query(c,r,'A','DoT')['Records'],{'192.0.2.44':60}); th.join(5)
    def test_doh_real(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                q=dns.message.from_wire(self.rfile.read(int(self.headers['Content-Length']))); wire=reply(q,'A','192.0.2.45').to_wire()
                self.send_response(200); self.send_header('Content-Type','application/dns-message'); self.send_header('Content-Length',str(len(wire))); self.end_headers(); self.wfile.write(wire)
            def log_message(self,*args): pass
        try: server=HTTPServer(('127.0.0.1',0),Handler)
        except OSError as exc: self.skipTest(str(exc))
        server.socket=self.context.wrap_socket(server.socket,server_side=True); server.timeout=5; self.addCleanup(server.server_close)
        th=threading.Thread(target=server.handle_request,daemon=True); th.start()
        c,rs,_=config('--group','Custom','--server','127.0.0.1','--tls-ca-file',self.cert)
        r=dict(rs[0],DoH=f'https://localhost:{server.server_port}/dns-query')
        self.assertEqual(d.query(c,r,'A','DoH')['Records'],{'192.0.2.45':60}); th.join(5)

@unittest.skipUnless(shutil.which('busybox') and shutil.which('jq') and sys.platform=='linux','BusyBox and jq needed')
class LiteTests(unittest.TestCase):
    def test_busybox_mock_nslookup_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); mock=root/'nslookup'; marker=root/'calls.txt'; mock.write_text('#!/bin/sh\nprintf \"%s\\n\" \"$1\" >> \"$DNS_CHECKER_TEST_MARKER\"\nprintf "Server: 192.0.2.53\\nAddress: 192.0.2.53:53\\n\\nName: example.com\\nAddress: 192.0.2.42\\nName: example.com\\nAddress: 2001:db8::42\\n"\n'); mock.chmod(0o755)
            cfg=root/'cfg.json'; cfg.write_text(json.dumps({'Domain':'example.com','Group':'Custom','Server':['192.0.2.53'],'Type':'Both','NoPing':True,'OpenWrtOutputDir':tmp}))
            p=subprocess.run(['busybox','ash',str(d.ROOT/'check-dns-openwrt.sh'),'--config',str(cfg)],env={**os.environ,'PATH':tmp+os.pathsep+os.environ['PATH'],'DNS_CHECKER_USE_PATH_NSLOOKUP':'1','DNS_CHECKER_TEST_MARKER':str(marker)},capture_output=True,text=True,timeout=20)
            self.assertEqual(p.returncode,0,p.stderr+p.stdout); self.assertIn('2/2 positive DNS answers',p.stdout)
            self.assertEqual(marker.read_text(encoding='utf-8').splitlines(),['-type=A','-type=AAAA'])
            report=next(root.glob('*.tsv')).read_text(encoding='utf-8'); self.assertIn('A\tOK\t192.0.2.42',report); self.assertIn('AAAA\tOK\t2001:db8::42',report); self.assertNotIn('A\tOK\t192.0.2.53',report)
    def test_busybox_list(self):
        p=subprocess.run(['busybox','ash',str(d.ROOT/'check-dns-openwrt.sh'),'--config',str(d.ROOT/'config.json'),'--list','--group','RU'],capture_output=True,text=True,timeout=20)
        self.assertEqual(p.returncode,0,p.stderr); self.assertEqual(len(p.stdout.splitlines()),14)

if __name__=='__main__': unittest.main()
