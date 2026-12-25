"""Actual Textual pilot, no DNS, external calls, report writes or live config."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch

import pytest

textual=pytest.importorskip("textual")
from textual.widgets import Input,Select,Static,Switch,TabbedContent
from textual_ui import CheckerApp
import ui_help

def test_full_preserves_explicit_network_and_storage_and_f1(tmp_path):
    cfg=json.loads((Path(__file__).resolve().parents[1]/"config.json").read_text(encoding="utf-8"))
    cfg.update(Database=str(tmp_path/"absent.sqlite3"),NoPing=True,PublicIP=False,ASN=True,HTTP=False,Route=True,SQLite=False,History=False,Html=True,NoSave=True)
    prohibited=Mock(side_effect=AssertionError("DNS or storage action not permitted"))
    engine=SimpleNamespace(VERSION="32.0.20",GROUPS=["All"],TRANSPORTS=["Auto","All"],TYPES=["A"],ROOT=tmp_path,
                          select_resolvers=prohibited,scan=prohibited,parse_args=prohibited)
    async def exercise():
        with patch("textual_ui.network_tools.interfaces",return_value=[]),patch("socket.getaddrinfo",side_effect=AssertionError("network")),patch("socket.create_connection",side_effect=AssertionError("network")):
            app=CheckerApp(cfg,engine)
            async with app.run_test(size=(130,44)) as pilot:
                values=lambda:{key:app.query_one("#"+key,Switch).value for key in app.TOGGLES}
                prior=values()
                app.action_full()
                assert app.query_one("#Transport",Select).value=="All"
                expected={**prior,"Authoritative":True,"Interception":True,"NoPing":False}
                assert values()==expected
                # F1 keyboard route with actual focused field and visible tab.
                app.query_one("#Domain",Input).focus()
                await pilot.pause()
                await pilot.press("f1")
                await pilot.pause()
                assert app.query_one(TabbedContent).active=="help_tab"
                rendered=str(app.query_one("#help_text",Static).render())
                assert ui_help.hint("Domain") in rendered
                assert "дополнительные сетевые проверки" in rendered
                assert values()==expected
                # Busy actions report reasons and cannot mutate config or invoke engine.
                app.running=True
                app.query_one("#Transport",Select).value="Auto"
                busy=values()
                with patch.object(app,"notify") as notice:
                    app.action_full();app.action_save();app.action_start();app.action_watch()
                    assert all("недоступ" in str(c) or "выполняется" in str(c) for c in notice.call_args_list)
                    assert app.query_one("#Transport",Select).value=="Auto"
                    assert values()==busy
                    app.action_help()
                    assert "недоступны до завершения" in str(app.query_one("#help_text",Static).render())
                    app.action_stop();assert app.stop_event.is_set()
                    app.running=False;app.stop_event.clear();app.action_stop()
                    assert not app.stop_event.is_set()
                    assert "Нет активной диагностики" in str(notice.call_args)
                assert not (tmp_path/"config.local.json").exists()
                assert not (tmp_path/"absent.sqlite3").exists()
                prohibited.assert_not_called()
    asyncio.run(exercise())
