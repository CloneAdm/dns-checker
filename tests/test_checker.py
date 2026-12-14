import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_dns as d

ANSWER=''';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42
;; ANSWER SECTION:
example.com. 60 IN CNAME target.example.com.
target.example.com. 42 IN A 192.0.2.10

;; ADDITIONAL SECTION:
other.example.com. 60 IN A 192.0.2.99
'''

class CheckerTests(unittest.TestCase):
    def test_answer_section(self):
        self.assertEqual(d.parse_dig(ANSWER,'A'),('OK',{'192.0.2.10':42},'target.example.com.'))
        self.assertEqual(d.parse_dig(ANSWER,'AAAA')[0],'NO_RECORDS')
        self.assertEqual(d.parse_dig(ANSWER.replace('NOERROR','NXDOMAIN'),'AAAA')[0],'NXDOMAIN')
    def test_config(self):
        cfg,servers,_=d.parse_args(['--config',str(d.ROOT/'config.json'),'--group','RU','--count','5'])
        self.assertEqual(len(servers),13); self.assertEqual(cfg['Count'],5)
    def test_custom(self):
        _,servers,_=d.parse_args(['--group','Custom','--server','8.8.8.8,1.1.1.1','--server','8.8.8.8'])
        self.assertEqual(len(servers),2)
    def test_report_and_ping_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            ping_output='3 packets transmitted, 2 received, 33.3333% packet loss\nrtt min/avg/max/mdev = 1.0/2.5/4.0/0.0 ms'
            def fake_run(args,timeout):
                return subprocess.CompletedProcess(args,0 if args[0]=='dig' else 1,ANSWER if args[0]=='dig' else ping_output,'')
            with patch.object(d,'run',side_effect=fake_run) as run, patch.object(d.shutil,'which',return_value='/fake'), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(d.main(['--group','Custom','--server','8.8.8.8,1.1.1.1','--output-dir',tmp]),0)
            self.assertEqual(run.call_count,3)
            report=json.loads(next(Path(tmp).glob('*.json')).read_text())
            self.assertEqual(report['Summary']['UniqueIPs'],1)
            self.assertEqual(report['Results'][0]['Ping'],'PARTIAL')
            self.assertEqual(report['Results'][0]['RTT_ms'],2.5)
            self.assertEqual(len(list(Path(tmp).iterdir())),3)
    def test_timeout(self):
        cfg,servers,_=d.parse_args(['--group','Custom','--server','8.8.8.8'])
        with patch.object(d,'run',side_effect=subprocess.TimeoutExpired('dig',3)):
            q,rows=d.query(cfg,servers[0],'A')
        self.assertEqual(q['Status'],'TIMEOUT'); self.assertIsNone(rows[0]['IP'])

if __name__=='__main__': unittest.main()
