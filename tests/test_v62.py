"""Регрессии общего фокуса, таблицы и локальной истории доменов."""
import asyncio
import json
from unittest.mock import patch
from prompt_toolkit.data_structures import Size
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output import DummyOutput
import dashboard as b
import check_dns as d


def cfg():
    return d.parse_args(['--config',str(d.ROOT/'config.json'),'--group','Custom','--server','127.0.0.1','--no-save','--no-ping'])[0]


class WideOutput(DummyOutput):
    def get_size(self):
        return Size(rows=40,columns=150)


async def wait_until(predicate):
    """Ждём обработки события, а не предполагаем скорость терминала CI."""
    async def loop():
        while not predicate(): await asyncio.sleep(.02)
    await asyncio.wait_for(loop(),3)


def screen_position(app,control):
    for win,pos in app.renderer.last_rendered_screen.visible_windows_to_write_positions.items():
        if win.content is control:return pos
    raise AssertionError('Панель не отрисована')


def mouse(inp,pos,button,x=1,y=1,release=False):
    # SGR-координаты терминала начинаются с единицы.
    inp.send_text(f'\x1b[<{button};{pos.xpos+x+1};{pos.ypos+y+1}{"m" if release else "M"}')


def query(name,ip,ms):
    return dict(Provider=name,DNS='127.0.0.1',Type='A',Transport='UDP',ActualTransport='UDP',Status='OK',Records={ip:300},DNS_ms=ms,AD=False,Attempts=1,Error='')


def test_real_wheel_keyboard_focus_and_tab():
    async def scenario():
        ui=b.Dashboard(cfg(),d); ui.lines=[f'Строка {i}' for i in range(100)]
        with create_pipe_input() as inp:
            app=ui.build(inp,WideOutput()); task=asyncio.create_task(app.run_async())
            try:
                await wait_until(lambda:app.renderer.last_rendered_screen is not None)
                assert ui.focus_current()=='menu'
                pos=screen_position(app,ui.journal.control)
                mouse(inp,pos,64)
                await wait_until(lambda:ui.focus_current()=='work' and ui.journal.buffer.document.cursor_position_row==96)
                assert not ui.follow_log
                inp.send_text('\x1b[A')
                await wait_until(lambda:ui.journal.buffer.document.cursor_position_row==95)
                assert ui.index==0
                ui.append('Новая строка'); await wait_until(lambda:'Новая строка' in ui.journal.text)
                assert ui.journal.buffer.document.cursor_position_row==95
                # Колесо над собственной полосой прокрутки действует в той же панели.
                pos=screen_position(app,ui.scroll_control); mouse(inp,pos,65,x=0)
                await wait_until(lambda:ui.journal.buffer.document.cursor_position_row==98)
                inp.send_text('\t'); await wait_until(lambda:ui.focus_current()=='menu')
                inp.send_text('\t'); await wait_until(lambda:ui.focus_current()=='stats')
                pos=screen_position(app,ui.menu_control); mouse(inp,pos,65)
                await wait_until(lambda:ui.focus_current()=='menu' and ui.index==3)
                inp.send_text('\x1b[B'); await wait_until(lambda:ui.index==4)
                inp.send_text('\t'); await wait_until(lambda:ui.focus_current()=='stats')
                inp.send_text('\t'); await wait_until(lambda:ui.focus_current()=='work')
                inp.send_text('\x1b[F'); await wait_until(lambda:ui.follow_log and ui.journal.buffer.document.cursor_position_row==100)
            finally:
                if not task.done():app.exit(result='quit')
                await task
    asyncio.run(scenario())


def test_real_click_sort_row_details_and_return():
    async def scenario():
        ui=b.Dashboard(cfg(),d); ui.report={'Queries':[query('Zulu','192.0.2.1',1),query('Alpha','192.0.2.2',10)]}; ui.edit('dns_rows')
        with create_pipe_input() as inp:
            app=ui.build(inp,WideOutput()); task=asyncio.create_task(app.run_async())
            try:
                await wait_until(lambda:app.renderer.last_rendered_screen is not None)
                pos=screen_position(app,ui.header_control); mouse(inp,pos,0,x=6,y=0,release=True)
                await wait_until(lambda:ui.sort_mode=='provider' and ui.journal.text.startswith('  1 Alpha'))
                assert ui.focus_current()=='work'
                pos=screen_position(app,ui.journal.control); mouse(inp,pos,0,x=2,y=1); mouse(inp,pos,0,x=2,y=1,release=True)
                await wait_until(lambda:ui.journal.buffer.document.cursor_position_row==1)
                inp.send_text('\r'); await wait_until(lambda:ui.view=='detail')
                assert ui.detail_query['Provider']=='Zulu' and '192.0.2.1' in ui.workspace_text()
                inp.send_text('\x1b'); await wait_until(lambda:ui.view=='dns_rows')
                await wait_until(lambda:ui.journal.buffer.document.cursor_position_row==1)
            finally:
                if not task.done():app.exit(result='quit')
                await task
    asyncio.run(scenario())


def test_collapsed_sections_keyboard():
    ui=b.Dashboard(cfg(),d)
    with create_pipe_input() as inp:
        app=ui.build(inp,WideOutput())
        inp.send_text('\x1b[D\x1b[B\x1b[D\x1b[C\x1b')
        assert app.run()=='quit'
        assert 'run' in ui.collapsed and 'Domain' not in ui.collapsed
        assert b.MENU[ui.index][0]=='Domain'
        assert not any('Запустить диагностику' in f[1] for f in ui.menu_text())


def test_live_groups_and_pending_ping():
    c=cfg(); c['NoPing']=False; ui=b.Dashboard(c,d); ui.running=True
    ui.live_queries=[query('A','192.0.2.1',1),query('B','192.0.2.2',10)]
    ui.total=3; ui.done=2; ui.positive=2
    text=''.join(f[1] for f in ui.summary())
    assert 'Групп ответов: 2' in text and 'предварительно' in text and 'ICMP: ожидание' in text
    assert 'медиана 5.5 / p95 10.0' in text
    ui.edit('groups'); assert 'Предварительные данные' in ui.workspace_text()
    ui.edit('dns_rows'); assert len(ui.table_rows)==2


def test_favorites_and_recent_local_only(tmp_path):
    c=cfg(); c['FavoriteDomains']=['example.net','HTTPS://bad.invalid','example.net',123]; ui=b.Dashboard(c,d)
    assert ui.favorite_domains==['example.net']
    ui.cfg['Domain']='example.org'; ui.toggle_favorite(); ui.remember_domain(); ui.remember_domain()
    assert ui.favorite_domains==['example.org','example.net'] and ui.recent_domains==['example.org']
    with patch.object(d,'ROOT',tmp_path):
        from runtime_paths import KEY,select
        paths=select(tmp_path,portable=True);ui.cfg[KEY]=paths.metadata(paths.overlay)
        ui.edit('save'); data=json.loads((tmp_path/'config.local.json').read_text())
    assert data['FavoriteDomains']==ui.favorite_domains and data['RecentDomains']==ui.recent_domains
    with patch.object(ui,'run_dialog',return_value='example.net'): ui.edit('favorites')
    assert ui.cfg['Domain']=='example.net' and not ui.running
