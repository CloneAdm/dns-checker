"""Проверки полноэкранного меню, обратных вызовов и загрузчиков."""
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch
import pytest
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output import DummyOutput
from prompt_toolkit.mouse_events import MouseEvent, MouseEventType, MouseButton
from prompt_toolkit.data_structures import Point
import check_dns as d
import dashboard as b


def cfg():
    return d.parse_args(['--config',str(d.ROOT/'config.json'),'--group','Custom','--server','127.0.0.1','--no-ping','--no-save'])[0]


def test_keyboard_and_tab():
    with create_pipe_input() as inp:
        ui=b.Dashboard(cfg(),d); app=ui.build(inp,DummyOutput())
        inp.send_text('\x1b[B\x1b[B\t\x1b[Z\x1b')
        assert app.run()=='quit'
        assert ui.index==2


def test_mouse_handler():
    ui=b.Dashboard(cfg(),d); ui.app=type('App',(),{'invalidate':lambda self:None})()
    idx=next(i for i,(key,_) in enumerate(b.MENU) if key=='NoPing')
    handler=next(f[2] for f in ui.menu_text() if f[1].strip().endswith('ICMP') and not f[1].startswith(' ·')); before=ui.cfg['NoPing']
    handler(MouseEvent(Point(x=1,y=idx),MouseEventType.MOUSE_UP,MouseButton.LEFT,frozenset()))
    assert ui.index==idx and ui.cfg['NoPing'] is not before


def test_validation_and_color():
    c=cfg(); b.update_value(c,'Ports','443,80,443',d); assert c['Ports']==[443,80]
    with pytest.raises(ValueError):b.update_value(c,'Workers','100',d)
    with pytest.raises(ValueError):b.update_value(c,'Domain','https://example.com',d)
    from prompt_toolkit.document import Document
    fragments=b.JournalLexer().lex_document(Document('DNS OK / TIMEOUT'))(0)
    assert ('class:good','OK') in fragments and ('class:bad','TIMEOUT') in fragments


def test_live_scan_callbacks(capsys):
    c=cfg(); rs=d.select_resolvers(c); logs=[]; ticks=[]; reports=[]
    def query(c,r,k,t):
        return dict(Group=r['Group'],Provider=r['Name'],DNS=r['DNS'],Type=k,Transport=t,ActualTransport=t,Status='OK',Records={'192.0.2.5':30},DNS_ms=1,Error='',AD=False)
    with patch.object(d,'query',side_effect=query):
        code,_=d.scan(c,rs,emit=logs.append,on_query=lambda *a:ticks.append(a),on_report=reports.append)
    assert code==0 and len(ticks)==1 and reports[0]['Summary']['Successful']==1
    assert 'СВОДКА' in ''.join(logs) and capsys.readouterr().out==''


def test_local_save_and_summary():
    ui=b.Dashboard(cfg(),d)
    with tempfile.TemporaryDirectory() as temp, patch.object(d,'ROOT',Path(temp)):
        assert ui.edit('save')
        assert (Path(temp)/'config.local.json').is_file()
        assert not (Path(temp)/'config.json').exists()
    ui.report={'Summary':{'Queries':1,'StatusCounts':{'OK':1}},'Ranking':[{'Provider':'DNS','Transport':'UDP','DNS_ms':2}]}
    assert ui.edit('results') and any('█' in line for line in ui.view_lines)


@pytest.mark.skipif(os.name=='nt',reason='Тест оболочки Bash')
def test_launcher_uv_and_explicit_python(tmp_path):
    fake=tmp_path/'uv'; fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n'); fake.chmod(0o755)
    env={**os.environ,'PATH':str(tmp_path)+os.pathsep+os.environ['PATH'],'DNS_CHECKER_OFFLINE':'1'}
    env.pop('DNS_CHECKER_PYTHON',None)
    p=subprocess.run(['bash',str(d.ROOT/'check-dns.sh'),'--version'],env=env,capture_output=True,text=True,check=True)
    assert '--offline' in p.stdout and '--no-dev' in p.stdout and 'check_dns.py' in p.stdout
    env['DNS_CHECKER_PYTHON']=os.sys.executable
    p=subprocess.run(['bash',str(d.ROOT/'check-dns.sh'),'--version'],env=env,capture_output=True,text=True,check=True)
    assert d.VERSION in p.stdout


@pytest.mark.skipif(os.name=='nt',reason='Тест оболочки sh')
def test_keenetic_help():
    p=subprocess.run(['sh',str(d.ROOT/'check-dns-keenetic.sh'),'--help'],capture_output=True,text=True,check=True)
    assert 'Entware' in p.stdout and '--install-deps' in p.stdout

@pytest.mark.parametrize('key,value',[('Group','unknown'),('Type','TXT'),('Transport','invalid'),('RouteMode','unknown')])
def test_invalid_menu_choice_does_not_mutate(key,value):
    import copy
    c=cfg();before=copy.deepcopy(c)
    with pytest.raises(ValueError):b.update_value(c,key,value,d)
    assert c==before

@pytest.mark.parametrize('url',['https://example.com:65536','https://example.com:0','https://@example.com','https://exam\nple.com'])
def test_http_url_validation_consistent(url):
    import copy
    c=cfg();before=copy.deepcopy(c)
    with pytest.raises(ValueError):b.update_value(c,'HTTPURLs',url,d)
    assert c==before
    with pytest.raises(SystemExit):d.parse_args(['--config',str(d.ROOT/'config.json'),'--http-url',url])



@pytest.mark.parametrize('value',[True,2.0,2.9,'2.9','1e1'])
def test_ui_integer_input_does_not_coerce(value):
    c=cfg();before=dict(c)
    with pytest.raises(ValueError):b.update_value(c,'Workers',value,d)
    assert c==before


@pytest.mark.parametrize('mode',['raise','return_after_stop'])
def test_lab_cancellation_is_not_success_or_error(mode):
    from cancellation import Cancelled
    ui=b.Dashboard(cfg(),d);ui.report={'Summary':{'Domain':'original'}}
    def work():
        if mode=='raise':raise Cancelled('stop')
        ui.stop.set();return ['late result']
    ui.start_lab('Лаборатория',work)
    ui.tasks.thread.join(5)
    assert not ui.tasks.active() and not ui.retry_running
    assert ui.tasks.snapshot()['State']=='CANCELLED' and ui.tasks.snapshot()['Error'] is None
    assert ui.lab_results['lab']==['Лаборатория остановлен']
    assert ui.report=={'Summary':{'Domain':'original'}}


def test_task_manager_explicit_cancelled_without_flag():
    from task_manager import TaskManager
    from cancellation import Cancelled
    manager=TaskManager()
    def work():raise Cancelled('stop')
    manager.start('task',work);manager.thread.join(5)
    assert manager.snapshot()['State']=='CANCELLED' and manager.snapshot()['Error'] is None
