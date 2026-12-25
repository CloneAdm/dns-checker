"""Offline actual CLI/TUI runtime-path acceptance, no user files or DNS."""
import asyncio
import hashlib
import json
from pathlib import Path
import os
import shutil
import subprocess
import sys
from unittest.mock import Mock
import pytest
import check_dns as d
import runtime_paths as rp
import ui_tools

def test_runtime_platform_layouts_are_lazy(tmp_path):
    source=tmp_path/"source";source.mkdir()
    home=tmp_path/"home"
    linux=rp.select(source,environ={},platform="linux",home=home)
    assert linux.overlay==home/".config/zeon/dns-checker/config.local.json"
    assert linux.history==home/".local/state/zeon/dns-checker/history.sqlite3"
    assert linux.reports==home/".local/share/zeon/dns-checker/reports"
    assert linux.cache==home/".cache/zeon/dns-checker"
    linux=rp.select(source,environ={"XDG_CONFIG_HOME":str(tmp_path/"xc"),"XDG_STATE_HOME":str(tmp_path/"xs"),"XDG_DATA_HOME":str(tmp_path/"xd"),"XDG_CACHE_HOME":str(tmp_path/"xa")},platform="linux",home=home)
    assert linux.overlay==tmp_path/"xc/zeon/dns-checker/config.local.json"
    assert linux.history==tmp_path/"xs/zeon/dns-checker/history.sqlite3"
    assert linux.reports==tmp_path/"xd/zeon/dns-checker/reports"
    assert linux.cache==tmp_path/"xa/zeon/dns-checker"
    win=rp.select(source,environ={"LOCALAPPDATA":str(tmp_path/"local")},platform="win32",home=home)
    assert win.overlay==tmp_path/"local/ZEON/DNS-Checker/config/config.local.json"
    mac=rp.select(source,environ={},platform="darwin",home=home)
    assert mac.history==home/"Library/Application Support/ZEON/DNS-Checker/state/history.sqlite3"
    assert mac.cache==home/"Library/Caches/ZEON/DNS-Checker"
    assert list(tmp_path.iterdir())==[source]

def test_runtime_legacy_preview_hold_and_explicit_portable(tmp_path,monkeypatch,capsys):
    source=tmp_path/"source";source.mkdir()
    shutil.copyfile(d.ROOT/"config.json",source/"config.json")
    old=source/"config.local.json";old.write_text('{"Domain":"legacy.example","Secret":"DO_NOT_EXPORT"}')
    (source/"data").mkdir();(source/"data/history.sqlite3").write_bytes(b"legacy")
    monkeypatch.setattr(d,"ROOT",source)
    monkeypatch.delenv("DNS_CHECKER_RUNTIME_ROOT",raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME",str(tmp_path/"external-config"))
    monkeypatch.setenv("XDG_STATE_HOME",str(tmp_path/"external-state"))
    monkeypatch.setenv("XDG_DATA_HOME",str(tmp_path/"external-data"))
    monkeypatch.setenv("XDG_CACHE_HOME",str(tmp_path/"external-cache"))
    with pytest.raises(SystemExit) as ex:d.parse_args(["--runtime-info"])
    assert ex.value.code==0
    rendered=capsys.readouterr().out;info=json.loads(rendered)
    assert info["requires_choice"] and info["legacy_present"] and "DO_NOT_EXPORT" not in rendered
    assert info["paths_scope"]=="mode_defaults_not_effective_config"
    assert info["effective_database"] is None and info["effective_reports"] is None
    assert info["selected_config_save_target"]==info["paths"]["config"]
    with pytest.raises(SystemExit) as ex:d.parse_args(["--list"])
    assert ex.value.code==2 and "Legacy local data" in capsys.readouterr().err
    cfg,_,_=d.parse_args(["--portable","--list"])
    assert cfg["Domain"]=="legacy.example" and Path(cfg["Database"])==source/"data/history.sqlite3"
    assert rp.from_cfg(cfg,source).resolve(cfg["OutputDir"],"output")==source/"reports"
    new,_,_=d.parse_args(["--runtime-root",str(tmp_path/"new"),"--list"])
    assert new["Domain"]!="legacy.example"
    assert Path(new["Database"])==tmp_path/"new/state/history.sqlite3"
    assert not (tmp_path/"new").exists() and not (tmp_path/"external-config").exists()
    assert (source/"data/history.sqlite3").read_bytes()==b"legacy" and "DO_NOT_EXPORT" in old.read_text()

def test_runtime_custom_absolute_and_nested_save_target(tmp_path):
    root=tmp_path/"runtime-custom";override=tmp_path/"override.json"
    override.write_text(json.dumps({"Domain":"fixture.example","Database":str(tmp_path/"custom.sqlite3"),"OutputDir":str(tmp_path/"my-reports"),"Other":True,rp.KEY:{"save":"unsafe"}}))
    cfg,_,_=d.parse_args(["--runtime-root",str(root),"--config",str(override),"--run"])
    assert cfg["Database"]==str(tmp_path/"custom.sqlite3")
    assert rp.from_cfg(cfg,d.ROOT).resolve(cfg["OutputDir"],"output")==tmp_path/"my-reports"
    assert rp.config_path(cfg,d.ROOT)==override
    new,_=ui_tools.validated({**cfg,"Domain":"changed.example"},d)
    assert rp.config_path(new,d.ROOT)==override and new["Database"]==cfg["Database"]
    rp.save_settings(new,d.ROOT,{"Domain":new["Domain"]})
    saved=json.loads(override.read_text())
    assert saved["Domain"]=="changed.example" and saved["Other"] and rp.KEY not in saved
    assert not root.exists()
    override.write_text('{"Database":"other.sqlite3"}')
    cfg,_,_=d.parse_args(["--runtime-root",str(root),"--config",str(override),"--run"])
    new,_=ui_tools.validated(cfg,d)
    rp.save_settings(new,d.ROOT,{"Database":new["Database"]})
    assert json.loads(override.read_text())["Database"]=="other.sqlite3"

def test_runtime_managed_paths_reject_traversal_and_source(tmp_path):
    with pytest.raises(ValueError):rp.select(d.ROOT,root=d.ROOT/"private")
    cfg,_,_=d.parse_args(["--runtime-root",str(tmp_path/"external"),"--run"])
    with pytest.raises(ValueError):rp.from_cfg(cfg,d.ROOT).resolve("../escape","output")
    if os.name=="posix":
        state=tmp_path/"external/state";state.mkdir(parents=True)
        (state/"history.sqlite3").symlink_to(d.ROOT/"config.json")
        with pytest.raises(SystemExit):d.parse_args(["--runtime-root",str(tmp_path/"external"),"--list"])

def test_runtime_actual_cli_history_cold_source(tmp_path):
    root=tmp_path/"external"
    bundled=d.ROOT/"config.json";before=hashlib.sha256(bundled.read_bytes()).hexdigest()
    env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1","PYTHONIOENCODING":"utf-8"}
    def call(*args):
        return subprocess.run([sys.executable,"-B",str(d.ROOT/"check_dns.py"),*args],
                              cwd=tmp_path,env=env,capture_output=True,text=True,encoding="utf-8",timeout=20,check=True)
    info=json.loads(call("--runtime-root",str(root),"--runtime-info").stdout)
    assert info["paths"]["database"]==str(root/"state/history.sqlite3") and not root.exists()
    assert "Всего:" in call("--runtime-root",str(root),"--list").stdout and not root.exists()
    assert json.loads(call("history","--runtime-root",str(root)).stdout)==[]
    assert (root/"state/history.sqlite3").is_file()
    override=tmp_path/"history-only.json";override.write_text('{"Database":"custom.sqlite3","Group":"invalid-for-diagnostics"}')
    assert json.loads(call("history","--runtime-root",str(root),"--config",str(override)).stdout)==[]
    assert (root/"state/custom.sqlite3").is_file()
    assert hashlib.sha256(bundled.read_bytes()).hexdigest()==before

def test_runtime_actual_textual_save(tmp_path,monkeypatch):
    pytest.importorskip("textual")
    from textual_ui import CheckerApp
    from textual.widgets import Input,Button
    root=tmp_path/"external"
    cfg,_,_=d.parse_args(["--runtime-root",str(root),"--config",str(d.ROOT/"config.json"),"--no-save","--run"])
    forbidden=Mock(side_effect=AssertionError("no network"))
    monkeypatch.setattr("textual_ui.network_tools.interfaces",lambda:[])
    monkeypatch.setattr("socket.getaddrinfo",forbidden)
    monkeypatch.setattr("socket.create_connection",forbidden)
    monkeypatch.setattr(d,"scan",forbidden)
    before=(d.ROOT/"config.json").read_bytes()
    async def run():
        app=CheckerApp(cfg,d)
        async with app.run_test(size=(130,45)) as pilot:
            await pilot.pause()
            app.query_one("#Domain",Input).value="fixture.example"
            from unittest.mock import patch
            with patch.object(app,"notify",wraps=app.notify) as notices:
                app.query_one("#save",Button).focus();await pilot.press("enter");await pilot.pause()
            saved=root/"config/config.local.json"
            assert any("Настройки сохранены: "+str(saved) in str(call) for call in notices.call_args_list)
            assert saved.is_file()
            obj=json.loads(saved.read_text())
            assert obj["Domain"]=="fixture.example" and rp.KEY not in obj
            assert obj["Database"]=="data/history.sqlite3"
            assert rp.config_path(app.cfg,d.ROOT)==saved
    asyncio.run(run())
    forbidden.assert_not_called()
    assert not (root/"state/history.sqlite3").exists()
    assert (d.ROOT/"config.json").read_bytes()==before

def test_runtime_actual_report_and_sqlite_write(tmp_path,monkeypatch,capsys):
    root=tmp_path/"external"
    forbidden=Mock(side_effect=AssertionError("no network"))
    monkeypatch.setattr("socket.getaddrinfo",forbidden)
    monkeypatch.setattr("socket.create_connection",forbidden)
    def query(c,r,k,t):
        return dict(Group=r["Group"],Provider=r["Name"],DNS=r["DNS"],Type=k,Transport=t,ActualTransport=t,
                    Status="OK",Records={"192.0.2.5":30},DNS_ms=1,Error="",AD=False)
    monkeypatch.setattr(d,"query",query)
    assert d.main(["--runtime-root",str(root),"--run","--no-ping","--group","Custom","--server","127.0.0.1",
                   "--type","A","--no-html","--sqlite"])==0
    assert (root/"state/history.sqlite3").is_file()
    assert list((root/"data/reports").glob("dns-results-*.json"))
    forbidden.assert_not_called();capsys.readouterr()

def test_runtime_scheduler_edit_is_local_only(tmp_path,monkeypatch):
    from dashboard import Dashboard
    from schedule_ui import action
    root=tmp_path/"external"
    cfg,_,_=d.parse_args(["--runtime-root",str(root),"--run"])
    ui=Dashboard(cfg,d)
    values=iter(["edit","fixture","example.com","300","Global","A","Auto","{}"])
    monkeypatch.setattr(ui,"run_dialog",lambda *a,**kw:next(values))
    forbidden=Mock(side_effect=AssertionError("no network"))
    monkeypatch.setattr(d,"query",forbidden)
    assert action(ui)
    schedule=root/"state/schedule.json"
    assert json.loads(schedule.read_text())[0]["name"]=="fixture"
    assert not ui.schedule_tasks.active()
    assert not (root/"state/history.sqlite3").exists()
    forbidden.assert_not_called()


def test_runtime_help_actual_textual_targets_and_cli_preview(tmp_path,monkeypatch,capsys):
    pytest.importorskip("textual")
    from textual_ui import CheckerApp
    from textual.widgets import Button,Static,TabbedContent
    import ui_help
    from dashboard import Dashboard
    source=tmp_path/"source";source.mkdir()
    shutil.copyfile(d.ROOT/"config.json",source/"config.json")
    legacy=source/"config.local.json";legacy.write_text('{"Domain":"legacy.example"}')
    outside=tmp_path/"custom";override=tmp_path/"overrides"/"config.local.json";override.parent.mkdir()
    override.write_text(json.dumps({"Domain":"fixture.example","Database":str(tmp_path/"actual.sqlite3"),
                                    "OutputDir":str(tmp_path/"actual-reports")}))
    monkeypatch.setattr(d,"ROOT",source)
    forbidden=Mock(side_effect=AssertionError("no diagnostic or network"))
    monkeypatch.setattr("textual_ui.network_tools.interfaces",lambda:[])
    monkeypatch.setattr("socket.getaddrinfo",forbidden)
    monkeypatch.setattr("socket.create_connection",forbidden)
    monkeypatch.setattr(d,"scan",forbidden)
    # Preview intentionally does not parse even malformed overlay.
    bad=tmp_path/"bad.json";bad.write_text("PRIVATE_INVALID_CONTENT")
    with pytest.raises(SystemExit) as ex:d.parse_args(["--runtime-root",str(outside),"--config",str(bad),"--runtime-info"])
    assert ex.value.code==0
    output=capsys.readouterr().out;info=json.loads(output)
    assert "PRIVATE_INVALID_CONTENT" not in output and info["custom_config_contents_read"] is False
    assert info["paths_scope"]=="mode_defaults_not_effective_config"
    assert info["selected_config_save_target"]==str(bad) and info["effective_database"] is None
    assert info["effective_reports"] is None
    configs=[]
    for args,mode,save,db,reports in (
        (["--portable"],"portable",legacy,source/"data/history.sqlite3",source/"reports"),
        (["--runtime-root",str(outside),"--config",str(override)],"custom",override,tmp_path/"actual.sqlite3",tmp_path/"actual-reports"),
        (["--runtime-root",str(outside),"--config",str(source/"config.json")],"custom",outside/"config/config.local.json",outside/"state/history.sqlite3",outside/"data/reports"),
    ):
        cfg,_,_=d.parse_args([*args,"--run"]);configs.append((cfg,mode,save,db,reports))
    before={p:p.read_bytes() for p in (legacy,override,source/"config.json",bad)}
    async def run():
        for cfg,mode,save,db,reports in configs:
            app=CheckerApp(cfg,d)
            async with app.run_test(size=(100,36)) as pilot:
                app.query_one("#save",Button).focus();await pilot.press("f1");await pilot.pause()
                assert app.query_one(TabbedContent).active=="help_tab"
                rendered=str(app.query_one("#help_text",Static).render())
                assert mode in app.title and mode in rendered
                assert "F2 — запись настроек: "+str(save) in rendered
                assert "SQLite: "+str(db) in rendered and "Отчёты: "+str(reports) in rendered
                assert "Автоматического переноса" in rendered
                for key in ("refresh","baseline","compare_history","open_history"):
                    app.query_one(TabbedContent).active="history_tab";await pilot.pause()
                    app.query_one("#"+key,Button).focus();await pilot.pause()
                    assert app.focused is app.query_one("#"+key,Button),key
                    await pilot.press("f1");await pilot.pause()
                    assert app.query_one(TabbedContent).active=="help_tab"
                    assert app.focused is app.query_one("#help_scroll")
                    assert ui_help.hint(key) in str(app.query_one("#help_text",Static).render())
            ui=Dashboard(cfg,d);assert ui.edit("help")
            assert "F2 — запись настроек: "+str(save) in ui.view_lines
    asyncio.run(run())
    # Plain menu asks about full exact path, not two overlapping basenames.
    import advanced
    cfg,_,_,_,_=configs[1]
    prompts=[];answers=iter(["s","n","q"])
    def read(prompt):prompts.append(prompt);return next(answers)
    cfg,servers,_=d.parse_args(["--runtime-root",str(outside),"--config",str(override),"--run"])
    assert advanced.tui(cfg,servers,forbidden,d,read=read)==0
    assert any(str(override) in q and "(y/N)" in q for q in prompts)
    assert not outside.exists() and not (tmp_path/"actual.sqlite3").exists()
    assert not (tmp_path/"actual-reports").exists() and not (source/"data").exists()
    assert all(p.read_bytes()==b for p,b in before.items())
    assert "не подтверждён" in " ".join(ui_help.runtime_summary({},source))
    forbidden.assert_not_called()
