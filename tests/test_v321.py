"""Регрессии по реальному Windows-логу 32.0.0, без внешних DNS-запросов."""
import hashlib
import json
import os
import sys
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import check_dns as d
from test_v6 import config,report


def test_writable_fsync_for_artifacts(tmp_path,monkeypatch):
    import httpx
    import database_tools as db
    import support_pack
    import anchor_update
    import root_anchors
    from observability import Store
    original=os.fsync
    checked=[]
    def sync(fd):
        # Windows requires a writable descriptor. Emulate that constraint on POSIX.
        if os.name!='nt':
            import fcntl
            assert fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDWR
        original(fd)
        checked.append(fd)
    monkeypatch.setattr(os,'fsync',sync)
    source=Store(tmp_path/'db.sqlite3'); ident=source.put(report())
    target=tmp_path/'backup.sqlite3'; db.backup(source.path,target)
    assert Store(target).get(ident)==source.get(ident)
    pack=tmp_path/'support.zip'; support_pack.create(pack,report())
    with zipfile.ZipFile(pack) as z:
        assert hashlib.sha256(z.read('summary.json')).hexdigest()==json.loads(z.read('SHA256.json'))['summary.json']
    ca=tmp_path/'ca'; ca.write_bytes(b'test ca');pin=hashlib.sha256(b'test ca').hexdigest()
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:['DS'])
    dest=tmp_path/'anchors.zip'
    with httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(200,content=b'fixture'))) as client:
        result=anchor_update.stage(dest,ca,pin,client)
    assert result['SHA256']==hashlib.sha256(dest.read_bytes()).hexdigest()
    assert len(checked)==3 and not list(tmp_path.glob('*.partial'))


def test_real_dialog_with_pipe():
    from prompt_toolkit.application import create_app_session
    from prompt_toolkit.input import create_pipe_input
    from prompt_toolkit.output import DummyOutput
    from prompt_toolkit.shortcuts import yes_no_dialog
    from dashboard import Dashboard
    with create_pipe_input() as pipe,create_app_session(input=pipe,output=DummyOutput()):
        ui=Dashboard(config('--no-save'),d)
        dialog=yes_no_dialog(title='Выход',text='Выйти?',yes_text='Выйти',no_text='Остаться')
        pipe.send_text('\r')
        assert ui.run_dialog(dialog,safe_exit=True) is False


def test_plain_tui_dispatch(monkeypatch):
    cfg,servers,_=d.parse_args(['--config',str(d.ROOT/'config.json'),'--plain-tui','--no-save'])
    assert cfg['TUI'] and cfg['PlainTUI']
    monkeypatch.setattr(d.advanced,'sys_tty',lambda:True)
    with patch.object(d.advanced,'tui',return_value=0) as menu,patch.object(d,'run',side_effect=AssertionError('Do not scan before menu choice')):
        assert d.launch_ui(cfg,servers)==0
        assert menu.call_args.args[:2]==(cfg,servers)


def test_ui_backend_selection(tmp_path):
    path=tmp_path/'local.json';path.write_text('{"LegacyTUI": true, "Textual": true}',encoding='utf-8')
    cfg,_,_=d.parse_args(['--config',str(path),'--textual'])
    assert cfg['TUI'] and cfg['Textual'] and not cfg['LegacyTUI']
    cfg,_,_=d.parse_args(['--config',str(path),'--legacy-tui'])
    assert cfg['TUI'] and cfg['LegacyTUI'] and not cfg['Textual']
    with pytest.raises(SystemExit):d.parse_args(['--textual','--run'])
    with pytest.raises(SystemExit):d.parse_args(['--plain-tui','--textual'])


def test_ui_error_visible(monkeypatch,capsys):
    import dashboard
    cfg,servers,_=d.parse_args(['--config',str(d.ROOT/'config.json'),'--tui','--legacy-tui'])
    monkeypatch.setattr(d.advanced,'sys_tty',lambda:True)
    monkeypatch.setattr(dashboard.Dashboard,'run',lambda self:(_ for _ in ()).throw(OSError('console unavailable')))
    assert d.launch_ui(cfg,servers)==2
    output=capsys.readouterr()
    assert 'console unavailable' in output.err and '--plain-tui' in output.err
    cfg['Textual']=True;cfg['LegacyTUI']=False
    monkeypatch.setitem(sys.modules,'textual_ui',SimpleNamespace(CheckerApp=lambda *a:SimpleNamespace(run=lambda:None,return_code=7)))
    assert d.launch_ui(cfg,servers)==7
    assert '7' in capsys.readouterr().err


def test_tui_noninteractive_no_scan(monkeypatch,capsys):
    monkeypatch.setattr(d.advanced,'sys_tty',lambda:False)
    with patch.object(d,'run',side_effect=AssertionError('No implicit scan')):
        assert d.main(['--config',str(d.ROOT/'config.json'),'--plain-tui'])==2
    assert 'терминал' in capsys.readouterr().err


@pytest.mark.parametrize('tty,explicit,expected',[(False,False,'utf-8'),(False,True,'cp1252'),(True,False,'cp1252')])
def test_cli_stream_encoding(tty,explicit,expected):
    import io
    class Stream(io.TextIOWrapper):
        def isatty(self):return tty
    raw=io.BytesIO()
    stream=Stream(raw,encoding='cp1252',errors='strict')
    try:
        d.configure_cli_stream(stream,explicit_encoding=explicit)
        assert stream.encoding.lower()==expected
        stream.write('Проверка');stream.flush()
        assert raw.getvalue()==('Проверка'.encode('utf-8') if expected=='utf-8' else 'Проверка'.encode('cp1252','backslashreplace'))
    finally:stream.detach()


@pytest.mark.parametrize('args',[['--help'],['tools','--help'],['web','--help']])
def test_cli_help_redirected(args):
    import subprocess
    env={**os.environ,'PYTHONIOENCODING':'cp1252:strict','PYTHONUTF8':'0'}
    proc=subprocess.run([sys.executable,str(d.ROOT/'check_dns.py'),*args],cwd=d.ROOT,env=env,capture_output=True,timeout=30)
    assert proc.returncode==0,proc.stderr.decode('cp1252',errors='replace')
    assert b'usage:' in proc.stdout.lower()
