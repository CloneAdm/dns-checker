import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import advanced as a
import check_dns as d
import console_ui as ui


def config(*args):
    return d.parse_args(['--config', str(d.ROOT/'config.json'), *args])


class ConsoleTests(unittest.TestCase):
    def test_default_menu_only_for_tty(self):
        with patch.object(a,'sys_tty',return_value=True):
            self.assertTrue(d.parse_args([])[0]['TUI'])
            self.assertFalse(d.parse_args(['--run'])[0]['TUI'])
            self.assertFalse(d.parse_args(['--domain','example.com'])[0]['TUI'])
        with patch.object(a,'sys_tty',return_value=False):
            self.assertFalse(d.parse_args([])[0]['TUI'])
            self.assertTrue(d.parse_args(['--tui'])[0]['TUI'])
    def test_menu_preset_custom_settings(self):
        cfg,rs,_=config(); seen=[]
        inputs=iter(['c','192.0.2.53','e','192.0.2.4','p','full','t','4','2000','2','2','3000','r','','q'])
        with contextlib.redirect_stdout(io.StringIO()):
            code=a.tui(cfg,rs,lambda c,r:seen.append((c,r)) or 0,d,read=lambda _:next(inputs))
        self.assertEqual(code,0); c,r=seen[0]; self.assertEqual(c['Count'],4); self.assertEqual(c['ExpectedIPs'],['192.0.2.4']); self.assertEqual(c['Transport'],'All'); self.assertTrue(c['Interception']); self.assertEqual(r[0]['DNS'],'192.0.2.53')
    def test_menu_saves_only_local_config(self):
        cfg,rs,_=config(); inputs=iter(['1','private.example','s','y','q'])
        with tempfile.TemporaryDirectory() as tmp, patch.object(d,'ROOT',Path(tmp)),contextlib.redirect_stdout(io.StringIO()):
            p=Path(tmp)/'config.local.json'; p.write_text('{"Other":true}')
            self.assertEqual(a.tui(cfg,rs,lambda *_:0,d,read=lambda _:next(inputs)),0)
            saved=json.loads(p.read_text()); self.assertEqual(saved['Domain'],'private.example'); self.assertTrue(saved['Other']); self.assertFalse((Path(tmp)/'config.json').exists())
    def test_assessment_inconclusive_not_false_success(self):
        cfg,_,_=config('--full','--no-ping'); summary=dict(StatusCounts={'TIMEOUT':2},Queries=2,Successful=0,AuthorityDifferences=0,AuthorityStatus='INCONCLUSIVE',HistoryCompared=0,HistoryChanges=0,MonitorEvents=0,ExpectedMismatches=0)
        rows=ui.assessment(summary,[dict(Type='A',Status='TIMEOUT',Records={})],[],[],{},cfg)
        levels={r['Check']:r['Level'] for r in rows}
        self.assertEqual(levels['DNS availability'],'INCONCLUSIVE'); self.assertEqual(levels['Interception signals'],'INCONCLUSIVE'); self.assertEqual(levels['ICMP'],'INFO')
    def test_assessment_divergent_ips(self):
        cfg,_,_=config('--no-ping'); summary=dict(StatusCounts={'OK':2},Queries=2,Successful=2,HistoryCompared=0,HistoryChanges=0,MonitorEvents=0)
        rows=ui.assessment(summary,[dict(DNS='192.0.2.53',Transport='UDP',Type='A',Status='OK',Records={'192.0.2.1':60}),dict(DNS='192.0.2.54',Transport='UDP',Type='A',Status='OK',Records={'192.0.2.2':60})],[],[],{},cfg)
        self.assertEqual(next(r['Level'] for r in rows if r['Check']=='DNS agreement'),'WARN')

    def test_assessment_missing_resolver_is_inconclusive(self):
        cfg,_,_=config('--no-ping'); summary=dict(StatusCounts={'OK':2},Queries=2,Successful=2,HistoryCompared=0,HistoryChanges=0,MonitorEvents=0)
        queries=[dict(Type='A',Status='OK',Records={ip:60}) for ip in ('192.0.2.1','192.0.2.2')]
        rows=ui.assessment(summary,queries,[],[],{},cfg)
        self.assertEqual(next(r['Level'] for r in rows if r['Check']=='DNS agreement'),'INCONCLUSIVE')

    def test_assessment_same_resolver_conflict_is_inconclusive(self):
        cfg,_,_=config('--no-ping'); summary=dict(StatusCounts={'OK':2},Queries=2,Successful=2,HistoryCompared=0,HistoryChanges=0,MonitorEvents=0)
        queries=[dict(DNS='192.0.2.53',Transport='UDP',Type='A',Status='OK',Records={ip:60}) for ip in ('192.0.2.1','192.0.2.2')]
        rows=ui.assessment(summary,queries,[],[],{},cfg)
        self.assertEqual(next(r['Level'] for r in rows if r['Check']=='DNS agreement'),'INCONCLUSIVE')

    def test_assessment_matching_resolvers_with_timeout_is_inconclusive(self):
        cfg,_,_=config('--no-ping'); summary=dict(StatusCounts={'OK':2,'TIMEOUT':1},Queries=3,Successful=2,HistoryCompared=0,HistoryChanges=0,MonitorEvents=0)
        queries=[dict(DNS=dns,Transport='UDP',Type='A',Status='OK',Records={'192.0.2.1':60}) for dns in ('192.0.2.53','192.0.2.54')]
        queries.append(dict(DNS='192.0.2.55',Transport='UDP',Type='A',Status='TIMEOUT',Records={}))
        rows=ui.assessment(summary,queries,[],[],{},cfg)
        self.assertEqual(next(r['Level'] for r in rows if r['Check']=='DNS agreement'),'INCONCLUSIVE')

    def test_assessment_complete_matching_resolvers_is_good(self):
        cfg,_,_=config('--no-ping'); summary=dict(StatusCounts={'OK':2},Queries=2,Successful=2,HistoryCompared=0,HistoryChanges=0,MonitorEvents=0)
        queries=[dict(DNS=dns,Transport='UDP',Type='A',Status='OK',Records={'192.0.2.1':60}) for dns in ('192.0.2.53','192.0.2.54')]
        rows=ui.assessment(summary,queries,[],[],{},cfg)
        self.assertEqual(next(r['Level'] for r in rows if r['Check']=='DNS agreement'),'GOOD')
