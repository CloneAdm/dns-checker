"""Настоящий Chromium + Uvicorn: SSE, HTTP Basic и веб-редактор расписания."""
import json
import os
import re
import shutil
import socket
import threading
import time
import pytest
from test_v6 import report


def test_live_browser_and_schedule(tmp_path):
    required=os.environ.get('DNS_CHECKER_REQUIRE_BROWSER')=='1'
    if required:
        from playwright.sync_api import sync_playwright
    else:
        sync_playwright=pytest.importorskip('playwright.sync_api').sync_playwright
    from playwright.sync_api import expect
    import uvicorn
    from web_dashboard import create_app
    from observability import Store
    db=tmp_path/'db';schedule=tmp_path/'schedule.json';store=Store(db);store.put(report())
    app=create_app(db,'r'*32,schedule_file=schedule,schedule_token='w'*32)
    sock=socket.socket();sock.bind(('127.0.0.1',0));sock.listen(128);port=sock.getsockname()[1]
    server=uvicorn.Server(uvicorn.Config(app,log_level='error',lifespan='off'))
    thread=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True);thread.start()
    try:
        deadline=time.monotonic()+10
        while not server.started and time.monotonic()<deadline:time.sleep(.05)
        assert server.started
        with sync_playwright() as p:
            executable=os.environ.get('DNS_CHECKER_CHROMIUM') or (None if required else shutil.which('chromium') or shutil.which('chromium-browser'))
            try:browser=p.chromium.launch(headless=True,**({'executable_path':executable} if executable else {}),args=['--no-sandbox'],timeout=10000)
            except Exception as exc:
                if required:raise
                pytest.skip('Chromium недоступен: '+type(exc).__name__)
            try:
                context=browser.new_context(http_credentials={'username':'checker','password':'r'*32})
                page=context.new_page();base=f'http://127.0.0.1:{port}'
                try:response=page.goto(base+'/live')
                except Exception as exc:
                    if not required and 'ERR_BLOCKED_BY_ADMINISTRATOR' in str(exc):pytest.skip('Политика среды блокирует Chromium HTTP')
                    raise
                assert response is not None and response.ok
                csp=response.headers['content-security-policy']
                assert "script-src 'self'" in csp.split('; ')
                assert "'unsafe-eval'" not in csp
                expect(page.locator('#totals')).to_have_text('1 / 1',timeout=10000)
                second=report();second['Summary']['Domain']='<img src=x onerror=alert(1)>'
                with pytest.raises(ValueError,match='домен'):store.put(second)
                second['Summary']['Domain']='second.example';store.put(second)
                expect(page.locator('#totals')).to_have_text('2 / 2',timeout=10000)
                expect(page.locator('#rows')).to_contain_text('second.example')
                assert page.locator('#rows img').count()==0
                response=page.goto(base+'/schedule')
                assert response is not None and response.ok
                assert response.headers['content-security-policy']==csp
                jobs=[{'name':'home','domain':'example.com','interval':60}]
                page.locator('#jobs').fill(json.dumps(jobs));page.locator('#token').fill('w'*32);page.locator('button').click()
                expect(page.locator('#result')).to_have_text(re.compile(r'^Сохранено'),timeout=10000)
                assert page.locator('#token').input_value()=='' and json.loads(schedule.read_text())[0]['name']=='home'
                assert 'w'*32 not in schedule.read_text()
                context.close()
            finally:browser.close()
    finally:
        server.should_exit=True;thread.join(10);sock.close()


def test_live_dom_offline():
    """Браузер без сетевого доступа: синтетические события вместо HTTP/SSE."""
    from web_live import SCRIPT
    required=os.environ.get('DNS_CHECKER_REQUIRE_BROWSER')=='1'
    if required:
        from playwright.sync_api import sync_playwright
    else:
        sync_playwright=pytest.importorskip('playwright.sync_api').sync_playwright
    with sync_playwright() as p:
        executable=os.environ.get('DNS_CHECKER_CHROMIUM') or (None if required else shutil.which('chromium') or shutil.which('chromium-browser'))
        try:browser=p.chromium.launch(headless=True,**({'executable_path':executable} if executable else {}),args=['--no-sandbox'],timeout=10000)
        except Exception as exc:
            if required:raise
            pytest.skip('Chromium недоступен: '+type(exc).__name__)
        try:
            page=browser.new_page();page.set_content('<p id="state"></p><b id="totals"></b><meter id="ratio"></meter><table><tbody id="rows"></tbody></table>')
            page.evaluate("() => {window.EventSource=class {constructor(){window.testStream=this} close(){this.closed=true}};}")
            page.add_script_tag(content=SCRIPT)
            page.evaluate("testStream.onmessage({data:JSON.stringify({Successful:1,Queries:2,RecentRuns:[{received:'UTC',agent:'<img src=x onerror=alert(1)>',profile:'direct',domain:'<svg onload=alert(1)>',successful:1,queries:2}]})})")
            assert page.locator('#totals').inner_text()=='1 / 2' and page.locator('#rows img, #rows svg').count()==0
            assert '<img src=x onerror=alert(1)>' in page.locator('#rows').inner_text()
            assert '<svg onload=alert(1)>' in page.locator('#rows').inner_text()
            page.evaluate("testStream.onmessage({data:JSON.stringify({Successful:0,Queries:0,RecentRuns:[{received:'UTC',agent:'local',profile:'direct',domain:'example.com',successful:1,queries:2}]})})")
            assert 'Некорректные' in page.locator('#state').inner_text() and page.locator('#totals').inner_text()=='1 / 2'
            page.evaluate('testStream.onerror()');assert 'Переподключение' in page.locator('#state').inner_text()
            page.evaluate("testStream.onmessage({data:'bad JSON'})");assert 'Некорректные' in page.locator('#state').inner_text()
            page.evaluate("testStream.onmessage({data:JSON.stringify({Successful:0,Queries:1,RecentRuns:[null]})})")
            assert page.locator('#totals').inner_text()=='1 / 2' and page.locator('#rows tr').count()==1
        finally:browser.close()


def test_browser_locator_assertions_under_csp():
    """Real Chromium DOM assertions under strict CSP, without network or eval."""
    required=os.environ.get('DNS_CHECKER_REQUIRE_BROWSER')=='1'
    if required:
        from playwright.sync_api import sync_playwright
    else:
        sync_playwright=pytest.importorskip('playwright.sync_api').sync_playwright
    from playwright.sync_api import expect
    with sync_playwright() as p:
        executable=os.environ.get('DNS_CHECKER_CHROMIUM') or (None if required else shutil.which('chromium') or shutil.which('chromium-browser'))
        try:browser=p.chromium.launch(headless=True,**({'executable_path':executable} if executable else {}),args=['--no-sandbox'],timeout=10000)
        except Exception as exc:
            if required:raise
            pytest.skip('Chromium недоступен: '+type(exc).__name__)
        try:
            page=browser.new_page()
            page.set_content("""<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'"><b id="totals">2 / 2</b><p id="result">Сохранено. Запустите расписание отдельно.</p>""")
            expect(page.locator('#totals')).to_have_text('2 / 2')
            expect(page.locator('#result')).to_have_text(re.compile(r'^Сохранено'))
        finally:browser.close()
