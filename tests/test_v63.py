"""Регрессии инструментов анализа, профилей и разворачиваемой рабочей области."""
import asyncio
import csv
import json
from unittest.mock import patch
from prompt_toolkit.input import create_pipe_input
import check_dns as d
import dashboard as b
import ui_tools as u
import observability as obs
from test_v62 import cfg, query, WideOutput, wait_until, screen_position, mouse


def test_profiles_roundtrip_and_validation(tmp_path):
    ui=b.Dashboard(cfg(),d)
    ui.cfg.update(CollectorURL='https://collector.example', Telegram=True, Domain='example.net')
    with patch.object(ui,'run_dialog',return_value='home'):ui.edit('profile_save')
    assert 'CollectorURL' not in ui.profiles['home'] and 'Telegram' not in ui.profiles['home']
    ui.cfg['Domain']='example.org'
    with patch.object(ui,'run_dialog',return_value='home'):ui.edit('profile_load')
    assert ui.cfg['Domain']=='example.net' and ui.cfg['CollectorURL']=='https://collector.example'
    with patch.object(d,'ROOT',tmp_path):ui.edit('save')
    data=json.loads((tmp_path/'config.local.json').read_text()); assert data['UIProfiles']['home']['Domain']=='example.net'
    assert not (tmp_path/'config.json').exists()


def test_export_escapes_formula(tmp_path):
    row=query('=1+1','192.0.2.1',12)
    path=u.export_query(tmp_path,row,'example.net',d)
    with path.open(encoding='utf-8-sig',newline='') as f:result=next(csv.DictReader(f))
    assert result['Provider']=="'=1+1" and json.loads(result['Records'])=={'192.0.2.1':300}
    assert u.export_query(tmp_path,row,'example.net',d)!=path


def test_retry_resolver_and_transports():
    c=cfg(); r=dict(Name='Local',DNS='127.0.0.1',Group='Custom',Port=5353,DoH='https://example.net/dns-query')
    row=query('Local','192.0.2.1',1); row['ResolverPort']=5353
    jobs=u.retry_jobs(c,[r],row,True)
    assert [j[2] for j in jobs]==['UDP','TCP','DoH']
    assert all(j[0]['Port']==5353 for j in jobs)
    assert u.retry_jobs(c,[r],row,False)[0][2]=='UDP'


def test_network_tabs_distinguish_missing():
    report={'UniqueIPs':[{'IP':'192.0.2.1','Ping':'SKIP'}], 'Ports':[{'IP':'192.0.2.1','Port':443,'Status':'OPEN'}], 'Network':{'HTTP':[{'URL':'https://example.net','Status':'OK','TLS':{'Status':'OK','Days':12}}]}}
    assert 'SKIP' in '\n'.join(u.table_view(report,'icmp',d))
    assert 'OPEN' in '\n'.join(u.table_view(report,'tcp',d))
    assert '12' in '\n'.join(u.table_view(report,'tls',d))
    assert 'Нет данных' in '\n'.join(u.table_view({},'http',d))


def test_real_maximize_and_tab_focus():
    async def scenario():
        ui=b.Dashboard(cfg(),d); ui.lines=['строка']*50
        with create_pipe_input() as inp:
            app=ui.build(inp,WideOutput()); task=asyncio.create_task(app.run_async())
            try:
                await wait_until(lambda:app.renderer.last_rendered_screen is not None)
                inp.send_text('\x1b[24~'); await wait_until(lambda:ui.maximized and ui.focus_current()=='work')
                await wait_until(lambda:all(w.content is not ui.menu_control for w in app.renderer.last_rendered_screen.visible_windows_to_write_positions))
                inp.send_text('\t'); await wait_until(lambda:not ui.maximized and ui.focus_current()=='menu')
                inp.send_text('\x1b[24~'); await wait_until(lambda:ui.maximized)
                inp.send_text('\x1b[24~'); await wait_until(lambda:not ui.maximized and ui.focus_current()=='work')
            finally:
                if not task.done():app.exit(result='quit')
                await task
    asyncio.run(scenario())


def test_retry_uses_original_snapshot_and_preserves_report():
    async def scenario():
        ui=b.Dashboard(cfg(),d); ui.scan_cfg={**ui.cfg,'Domain':'example.net'}; ui.cfg['Domain']='example.org'
        ui.scan_servers=[dict(Name='Local',DNS='127.0.0.1',Group='Custom')]
        row=query('Local','192.0.2.1',1); ui.report={'Queries':[row]}; ui.edit('dns_rows'); calls=[]
        def fake(c,r,k,t):calls.append((c['Domain'],t)); return query('Local','192.0.2.2',2)
        with create_pipe_input() as inp, patch.object(d,'query',side_effect=fake):
            app=ui.build(inp,WideOutput()); task=asyncio.create_task(app.run_async())
            try:
                await wait_until(lambda:app.renderer.last_rendered_screen is not None)
                ui.focus_panel('work'); inp.send_text('\x12'); await wait_until(lambda:ui.view=='retry' and not ui.retry_running)
                assert calls==[('example.net','UDP')]
                assert ui.report['Queries']==[row] and ui.retry_rows[0]['Records']=={'192.0.2.2':300}
            finally:
                if not task.done():app.exit(result='quit')
                await task
    asyncio.run(scenario())


def test_history_compare_in_tui(tmp_path):
    c=cfg(); c['Database']=str(tmp_path/'history.sqlite3'); store=obs.Store(c['Database'])
    def report(ip):return {'Summary':{'Domain':c['Domain'],'Queries':1,'Successful':1,'UniqueIPs':1},'Queries':[query('Local',ip,1)]}
    a=store.put(report('192.0.2.1'),profile='direct'); z=store.put(report('192.0.2.2'),profile='vpn')
    ui=b.Dashboard(c,d)
    with patch.object(ui,'run_dialog',side_effect=[a,z]):ui.edit('compare_db')
    assert ui.view=='db' and '192.0.2.1' in ui.workspace_text() and '192.0.2.2' in ui.workspace_text()
    assert ui.report=={}


def test_clipboard_fallback():
    ui=b.Dashboard(cfg(),d); ui.view='detail'; ui.detail_query=query('Local','192.0.2.1',1); ui.app=type('App',(),{'invalidate':lambda self:None})()
    with patch.object(u,'copy_text',return_value=None):ui.copy_selected()
    assert ui.clipboard_text=='192.0.2.1' and 'недоступен' in ui.status


def test_right_click_row_action_real_terminal_event():
    async def scenario():
        ui=b.Dashboard(cfg(),d); ui.report={'Queries':[query('A','192.0.2.1',1),query('B','192.0.2.2',2)]}; ui.edit('dns_rows')
        with create_pipe_input() as inp:
            app=ui.build(inp,WideOutput()); task=asyncio.create_task(app.run_async())
            try:
                await wait_until(lambda:app.renderer.last_rendered_screen is not None)
                pos=screen_position(app,ui.journal.control)
                mouse(inp,pos,2,x=2,y=1); mouse(inp,pos,2,x=2,y=1,release=True)
                assert await asyncio.wait_for(task,3)=='row_actions'
                assert ui.focus_current()=='work' and ui.selected_query()['Provider']=='B'
            finally:
                if not task.done():app.exit(result='quit')
                await task
    asyncio.run(scenario())

def test_export_failure_leaves_no_partial_report(tmp_path,monkeypatch):
    import pytest
    monkeypatch.setattr(u.os,'fsync',lambda fd:(_ for _ in ()).throw(OSError('disk error')))
    with pytest.raises(OSError):u.export_query(tmp_path,{'Provider':'test'},'example.net',d)
    assert not list((tmp_path/'reports').iterdir())


def test_export_uses_explicit_domain(tmp_path):
    path=u.export_query(tmp_path,{'Domain':'wrong.example','Provider':'test'},'example.net',d)
    with path.open(encoding='utf-8-sig',newline='') as f:
        assert next(csv.DictReader(f))['Domain']=='example.net'

def test_profile_validation_silent_cli_exit():
    import pytest
    from types import SimpleNamespace
    def parse(*args):raise SystemExit(2)
    with pytest.raises(ValueError,match='без диагностики'):
        u.validated({},SimpleNamespace(parse_args=parse))
