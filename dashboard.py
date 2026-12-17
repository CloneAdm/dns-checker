"""Полноэкранная консоль: настройки, диагностика, журнал и статистика."""
import json
import threading
import ipaddress
import ui_help
from task_manager import TaskManager
from cancellation import Cancelled
from prompt_toolkit import Application
from prompt_toolkit.filters import Condition
from prompt_toolkit.key_binding import KeyBindings, merge_key_bindings
from prompt_toolkit.layout import Layout, HSplit, VSplit, Window, FormattedTextControl
from prompt_toolkit.layout.dimension import Dimension
from prompt_toolkit.mouse_events import MouseEventType, MouseButton
from prompt_toolkit.shortcuts import input_dialog, radiolist_dialog, message_dialog, yes_no_dialog
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import Frame, TextArea
from prompt_toolkit.document import Document
from prompt_toolkit.data_structures import Point
from prompt_toolkit.lexers import Lexer
from prompt_toolkit.validation import Validator
import re
import time
import statistics
import math
import answer_groups
import ui_tools
import diagnostics_lab as lab
import lab_ui
import copy
import observability
from prompt_toolkit.layout import ConditionalContainer

from ui_model import STYLE, MENU, SECTIONS, BOOLEANS, RANGES, update_value, JournalLexer


class Dashboard:
    def __init__(self,cfg,engine):
        self.cfg=dict(cfg); self.engine=engine; self.index=0; self.lines=[]; self.report={}; self.running=False; self.tasks=TaskManager(); self.schedule_tasks=TaskManager(); self.schedule_events=[]; self.stop=self.tasks.stop; self.app=None; self.status='Готово к запуску'; self.round=0; self.done=0; self.total=0; self.positive=0; self.current_ips=set(); self.lock=threading.Lock(); self.view='log'; self.view_lines=[]; self.saved_cfg=dict(cfg); self.filter_text=''; self.sort_mode='latency'; self.collapsed=set(); self.focus_name='menu'; self.follow_log=True; self.view_positions={}; self.table_rows=[]; self.keep_table_row=None; self.live_queries=[]; self.revision=0; self.started_at=None; self.finished_elapsed=0.0; self.detail_query=None; self.menu_width=43; self.favorite_domains=self.load_domains(cfg.get('FavoriteDomains',[])); self.recent_domains=self.load_domains(cfg.get('RecentDomains',[])); self.saved_domains=(list(self.favorite_domains),list(self.recent_domains))
        raw=cfg.get('UIProfiles',{}); self.profiles={k:ui_tools.profile_snapshot(v) for k,v in list(raw.items())[:50] if isinstance(k,str) and observability.NAME.fullmatch(k) and isinstance(v,dict)} if isinstance(raw,dict) else {}
        self.saved_profiles=copy.deepcopy(self.profiles); self.maximized=False; self.scan_cfg=None; self.scan_servers=[]; self.retry_rows=[]; self.clipboard_text=''; self.retry_domain=''; self.retry_running=False; self.catalog_change=None; self.benchmark_rows=[]; self.benchmark_total=0; self.benchmark_domain=''; self.lab_results={}

    @property
    def style(self):
        # Новые темы используют исходную палитру и не меняют раскладку.
        name=self.cfg.get('UITheme','classic')
        if name=='contrast': return Style.from_dict({**dict(STYLE.style_rules),'':'bg:#000000 #ffffff','frame.border':'#b7c5d8','frame.label':'#d9efff bold','active':'bg:#004f81 #ffffff bold','muted':'#c8c8c8','focus frame.border':'#00ffff bold','off':'#ffaeae'})
        if name=='amber': return Style.from_dict({**dict(STYLE.style_rules),'':'bg:#201b15 #f5ead5','title':'bg:#49341d #ffdd9c bold','frame.border':'#967044','frame.label':'#f5c981 bold','value':'#ffcb80 bold','focus frame.border':'#ffd37f bold','active':'bg:#6d4827 #ffffff bold','section':'bg:#3a2d20 #f1c47f bold','dialog':'bg:#3a2d20 #f5ead5','dialog.body':'bg:#3a2d20 #f5ead5'})
        return STYLE

    def load_domains(self,values):
        # Локальная история содержит только проверенные имена, без URL и секретов.
        if not isinstance(values,list): return []
        names=[]
        for value in values[:50]:
            try:
                temp={}; update_value(temp,'Domain',value,self.engine)
                if temp['Domain'] not in names:names.append(temp['Domain'])
            except (AttributeError,TypeError,ValueError,UnicodeError): continue
        return names

    def remember_domain(self):
        self.recent_domains=[self.cfg['Domain']]+[x for x in self.recent_domains if x!=self.cfg['Domain']][:19]

    def toggle_favorite(self):
        domain=self.cfg['Domain']
        if domain in self.favorite_domains:
            self.favorite_domains.remove(domain); self.status='Домен убран из избранного'
        else:
            self.favorite_domains=[domain]+self.favorite_domains[:49]; self.status='Домен добавлен в избранное (F2 — сохранить)'

    def append(self,text):
        with self.lock:
            self.lines.extend(str(text).rstrip().splitlines()); self.lines=self.lines[-2500:]
        if self.app: self.app.invalidate()

    def snapshot_queries(self):
        """Копия списка завершённых запросов для отрисовки без блокировки сети."""
        with self.lock:
            return list(self.report.get('Queries', self.live_queries))

    def agreement(self):
        return self.report.get('AnswerAgreement') or answer_groups.analyze(self.snapshot_queries())

    def summary(self):
        s=self.report.get('Summary',{}); n=s.get('Queries',self.total); ok=s.get('Successful',self.positive)
        pct=self.done/max(1,self.total); filled=min(22,int(22*pct))
        def check(key,count):
            status=s.get(key)
            if status in (None,'SKIP'): return 'не проверялось' if s else '—'
            if status=='PARTIAL_COVERAGE': return 'частичная проверка'
            if status in ('INCONCLUSIVE','NO_BASELINE'): return 'недостаточно данных' if status=='INCONCLUSIVE' else 'нет базы'
            return str(s.get(count,0))
        rows=self.snapshot_queries(); agreement=self.agreement()
        groups=s.get('AnswerGroups',len(agreement['Groups']) if rows else '—')
        divergent=s.get('DivergentRecordTypes',len(agreement['DivergentTypes']) if rows else '—')
        elapsed=s.get('ElapsedSeconds',round(time.monotonic()-self.started_at,1) if self.running and self.started_at is not None else self.finished_elapsed)
        latencies=sorted(q['DNS_ms'] for q in rows if q.get('Status')=='OK' and isinstance(q.get('DNS_ms'),(int,float)))
        latency=(f'медиана {statistics.median(latencies):.1f} / p95 {latencies[math.ceil(len(latencies)*.95)-1]:.1f} мс' if latencies else 'задержки —')
        ping=('откл.' if self.cfg['NoPing'] else s.get('ICMPReachable','ожидание' if self.running else '—'))
        return [('class:title',f'  {s.get("Domain",self.cfg["Domain"])}  |  {s.get("Group",self.cfg["Group"])} / {s.get("Transport",self.cfg["Transport"])} / {s.get("RecordType",self.cfg["Type"])}\n'),('class:muted',f' {self.status}  •  цикл {self.round}\n'),('class:good',f' {"█"*filled}{"░"*(22-filled)}  {self.done}/{self.total}\n'),('class:good' if ok==n and n else 'class:warn',f' Ответов: {ok}/{n}   IP: {s.get("UniqueIPs",len(self.current_ips))}   ICMP: {ping}\n'),('class:warn' if isinstance(divergent,int) and divergent else 'class:value',f' Групп ответов: {groups}   Типы с расхождениями: {divergent}'+(' (предварительно)' if self.running and not s and rows else '')+'\n'),('class:muted',f' Транспорты: {check("TransportComparisonStatus","TransportDifferences")}   Аномалии: {check("InterceptionStatus","InterceptionSignals")}\n'),('class:muted',f' История: {check("HistoryStatus","HistoryChanges")}   NS: {s.get("AuthorityStatus","—").replace("SKIP","не проверялось")}\n'),('class:muted',f' Время: {elapsed} с  •  Потоков: {s.get("Workers",self.cfg["Workers"])}  •  {latency}\n')]

    def workspace_text(self):
        if self.view=='log': return self.log()
        if self.view=='lab' and 'lab' in self.lab_results:return '\n'.join(self.clean(line) for line in self.lab_results['lab'])
        if self.view=='task_status':return 'ФОНОВЫЕ ЗАДАЧИ · F8 — остановить обе\n'+json.dumps({'Диагностика':self.tasks.snapshot(),'Расписание':self.schedule_tasks.snapshot()},ensure_ascii=False,indent=2)+'\n'+'\n'.join(self.schedule_events[-30:])
        return '\n'.join(self.clean(line).replace('\r',' ') if '\n' not in line else '\n'.join(self.clean(part) for part in line.splitlines()) for line in self.view_lines)

    def switch_view(self, key):
        if key=='log': self.view='log'
        else: self.edit(key)
        if self.app: self.app.invalidate()

    def section_for(self,index):
        return next(key for key,_ in reversed(MENU[:index+1]) if key in SECTIONS)

    def visible_menu(self):
        """Свёрнутый раздел остаётся доступен для выбора и раскрытия."""
        return [i for i,(key,_) in enumerate(MENU) if self.section_for(i) not in self.collapsed or key in SECTIONS]

    def menu_cursor(self):
        row=0
        for i in self.visible_menu():
            key=MENU[i][0]
            if i==self.index: return Point(x=0,y=row+(key in SECTIONS and key not in self.collapsed))
            row+=1+(key in SECTIONS and key not in self.collapsed)
        return Point(x=0,y=0)

    def move_menu(self,delta):
        visible=self.visible_menu(); index=visible.index(self.index) if self.index in visible else 0
        self.index=visible[max(0,min(len(visible)-1,index+delta))]

    def toggle_section(self,key=None,collapse=None):
        key=key or self.section_for(self.index)
        if collapse is None: collapse=key not in self.collapsed
        if collapse:
            self.collapsed.add(key)
            if self.section_for(self.index)==key:self.index=next(i for i,(k,_) in enumerate(MENU) if k==key)
        else:self.collapsed.discard(key)
        if self.app:self.app.invalidate()

    def focus_panel(self,name):
        """Один источник истины для мыши, клавиш, рамки и следующего Tab."""
        if name!='work':self.maximized=False
        self.focus_name=name
        if self.app and hasattr(self.app,'layout') and name in self.panel_controls:
            self.app.layout.focus(self.panel_controls[name]); self.app.invalidate()

    def focus_current(self):
        if self.app and hasattr(self.app,'layout'):
            for name,control in self.panel_controls.items():
                if self.app.layout.has_focus(control):return name
        return self.focus_name

    def bind_mouse_focus(self,control,name,scroll=None):
        original=control.mouse_handler
        def handle(event):
            if event.event_type in (MouseEventType.MOUSE_DOWN,MouseEventType.MOUSE_UP,MouseEventType.SCROLL_UP,MouseEventType.SCROLL_DOWN):
                self.focus_panel(name)
                if name=='work' and self.view=='log': self.follow_log=False
            if scroll is not None and event.event_type in (MouseEventType.SCROLL_UP,MouseEventType.SCROLL_DOWN):
                scroll(-1 if event.event_type==MouseEventType.SCROLL_UP else 1); return None
            return original(event)
        control.mouse_handler=handle

    def log(self):
        # Только данные, без интерпретации управляющих последовательностей от сети.
        with self.lock: lines=self.lines[-2500:]
        text='\n'.join(lines)
        return ''.join(c for c in text if c in '\n\t' or (ord(c)>=32 and ord(c)!=127 and not 128<=ord(c)<=159))

    def menu_text(self):
        out=[]
        for i in self.visible_menu():
            key,title=MENU[i]
            if key in SECTIONS:
                def section_click(event,key=key):
                    if event.event_type==MouseEventType.MOUSE_UP:
                        self.focus_panel('menu'); self.toggle_section(key); return None
                    return NotImplemented
                out.append(('class:active' if key in self.collapsed and i==self.index else 'class:section',f' {"▸" if key in self.collapsed else "▾"} {SECTIONS[key]}\n',section_click))
                if key in self.collapsed: continue
            def click(event,i=i):
                if event.event_type==MouseEventType.MOUSE_UP:
                    self.index=i
                    self.focus_panel('menu')
                    self.activate(); return None
                return NotImplemented
            val=self.cfg.get(key); enabled=None
            if key in BOOLEANS:
                enabled=not val if key in ('NoPing','NoSave') else val
                val='● ВКЛ' if enabled else '○ ВЫКЛ'
            if isinstance(val,list): val=','.join(map(str,val)) or '—'
            if isinstance(val,str) and not val: val='—'
            active=i==self.index
            label=f' {"›" if active else " "} {title}'
            out.append(('class:active' if active else 'class:item',label,click))
            if val is not None:
                out.append((('class:active ' if active else '')+('class:good' if enabled is True else 'class:off' if enabled is False else 'class:value'),f' · {val}',click))
            out.append(('', '\n',click))
        return out

    def activate(self):
        key=MENU[self.index][0]
        if key in self.collapsed: self.toggle_section(key,False); return
        if key in ('results','groups','catalog','help','dns_rows','icmp','tcp','http','tls','network','retry','task_status','lab_result'):
            self.switch_view(key); self.focus_panel('work'); return
        if key=='stop': self.stop.set(); self.schedule_tasks.cancel(); self.status='Остановка после текущего запроса/цикла'; self.app.invalidate(); return
        if self.running or self.retry_running or self.tasks.active():
            if key=='quit': self.status='Сначала F8 — остановка, затем F10 — выход'; self.app.invalidate()
            return
        if key=='favorite_add': self.toggle_favorite(); self.app.invalidate(); return
        if key in ('run','watch'):
            try:
                validated,selected=ui_tools.validated(self.cfg,self.engine)
                self.cfg=validated
                self.scan_cfg=copy.deepcopy(validated)
                if self.schedule_tasks.active(): self.scan_cfg['Workers']=min(self.scan_cfg['Workers'],16); self.scan_servers=copy.deepcopy(selected)
                if not selected: raise ValueError('Нет выбранных DNS')
            except ValueError as exc: self.append(str(exc)); return
            self.remember_domain(); self.running=True; self.stop.clear(); self.report={}; self.lines=[]; self.done=0; self.total=0; self.positive=0; self.current_ips=set(); self.view='log'; self.follow_log=True; self.view_positions={}; self.live_queries=[]; self.status='Проверка выполняется'; self.round=0; self.started_at=time.monotonic(); self.revision+=1
            self.tasks.start('Мониторинг' if key=='watch' else 'Диагностика', self.worker, (key=='watch',selected)); return
        if key in BOOLEANS:
            self.cfg[key]=not self.cfg[key]; self.app.invalidate(); return
        self.app.exit(result=key)

    def worker(self,watch,selected):
        previous=[]; cfg={**(self.scan_cfg or self.cfg),'Watch':watch,'Color':False}
        try:
            while not self.stop.is_set():
                self.round+=1; self.done=0; self.positive=0; self.current_ips=set(); self.report={}; self.live_queries=[]; self.revision+=1; self.started_at=time.monotonic(); self.total=len(list(self.engine.jobs_for(cfg,selected))); self.status='DNS-запросы'; self.app.invalidate()
                def on_query(i,n,q):
                    with self.lock:
                        self.done=i; self.total=n; self.positive+=q['Status']=='OK'; self.current_ips.update(q['Records']); self.live_queries.append(q); self.revision+=1
                    self.app.invalidate()
                def on_report(report):
                    with self.lock:
                        self.report=report; self.revision+=1
                    self.app.invalidate()
                code,previous=self.engine.scan(cfg,selected,previous,emit=self.append,on_query=on_query,on_report=on_report,stop=self.stop)
                self.status=f'Цикл {self.round}: код {code}'
                if code in (2,3,4,130) or not watch or (cfg['WatchRounds'] and self.round>=cfg['WatchRounds']): break
                self.status=f'Следующая проверка через {cfg["WatchIntervalSeconds"]} с'; self.app.invalidate()
                self.stop.wait(cfg['WatchIntervalSeconds'])
        except Cancelled as exc:self.tasks.fail(exc)
        except Exception as exc: self.tasks.fail(exc); self.append(f'Ошибка: {exc}'); self.status='Ошибка диагностики'
        finally:
            self.finished_elapsed=round(time.monotonic()-self.started_at,2) if self.started_at is not None else 0.0
            self.running=False
            if self.stop.is_set(): self.status='Мониторинг остановлен'
            self.app.invalidate()

    def build(self, input=None, output=None):
        menu=FormattedTextControl(self.menu_text,focusable=True,show_cursor=False,get_cursor_position=self.menu_cursor); self.menu_control=menu
        menu_window=Window(menu,wrap_lines=False,always_hide_cursor=True)
        stats=FormattedTextControl(self.summary,focusable=True,show_cursor=False)
        journal=TextArea(text=self.workspace_text(),read_only=True,scrollbar=False,wrap_lines=False,focusable=True,focus_on_click=True,lexer=JournalLexer())
        journal.window.cursorline=Condition(lambda:self.view in ('dns_rows','retry','benchmark') and self.focus_current()=='work')
        self.panel_controls={'menu':menu,'stats':stats,'work':journal.control}; self.journal=journal
        journal.buffer.cursor_position=len(journal.text) if self.view=='log' and self.follow_log else min(self.view_positions.get(self.view,0),len(journal.text))
        current_view=[self.view]; last_revision=[-1]
        def move_work(delta):
            self.focus_panel('work'); self.follow_log=False
            buf=journal.buffer; doc=buf.document
            row=max(0,min(len(doc.lines)-1,doc.cursor_position_row+delta))
            buf.exit_selection(); buf.cursor_position=doc.translate_row_col_to_index(row,doc.cursor_position_col)
        def scroll_text():
            # Полоса прокрутки тоже переводит фокус в рабочую область.
            info=journal.window.render_info
            height=max(1,info.window_height if info else 1)
            count=max(1,len(journal.buffer.document.lines))
            top=info.vertical_scroll if info else 0
            size=max(1,round(height*min(1,height/count)))
            start=round((height-size)*top/max(1,count-height))
            fragments=[]
            for y in range(height):
                def click(event,y=y):
                    if event.event_type in (MouseEventType.SCROLL_UP,MouseEventType.SCROLL_DOWN):
                        move_work(-3 if event.event_type==MouseEventType.SCROLL_UP else 3); return None
                    if event.event_type==MouseEventType.MOUSE_UP:
                        row=round(y/max(1,height-1)*(count-1)); move_work(row-journal.buffer.document.cursor_position_row); return None
                    return NotImplemented
                fragments.append(('class:value' if start<=y<start+size else 'class:muted','█' if start<=y<start+size else '░',click))
                if y<height-1: fragments.append(('', '\n',click))
            return fragments
        scroll_control=FormattedTextControl(scroll_text)
        self.bind_mouse_focus(scroll_control,'work',lambda delta:move_work(delta*3))
        self.scroll_control=scroll_control
        def refresh(app):
            self.focus_name=self.focus_current()
            selected=self.keep_table_row; self.keep_table_row=None
            if self.revision!=last_revision[0]:
                last_revision[0]=self.revision
                row=journal.buffer.document.cursor_position_row
                if selected is None and current_view[0]==self.view=='dns_rows' and row<len(self.table_rows): selected=self.table_rows[row]
                if self.view in ('results','groups','dns_rows','icmp','tcp','http','tls','network','retry','benchmark'): self.edit(self.view)

            text=self.workspace_text()
            if journal.text!=text or current_view[0]!=self.view or selected is not None:
                changed=current_view[0]!=self.view
                if changed:
                    self.view_positions[current_view[0]]=journal.buffer.cursor_position
                    current_view[0]=self.view
                pos=(len(text) if self.view=='log' and self.follow_log else min(self.view_positions.get(self.view,0) if changed else journal.buffer.cursor_position,len(text)))
                doc=Document(text,pos)
                if selected is not None and self.view=='dns_rows':
                    row=next((i for i,q in enumerate(self.table_rows) if q is selected or q==selected),None)
                    if row is not None: doc=Document(text,doc.translate_row_col_to_index(row,0))
                journal.buffer.set_document(doc,bypass_readonly=True)
        self.bind_mouse_focus(menu,'menu',lambda delta:self.move_menu(delta*3))
        self.bind_mouse_focus(stats,'stats',lambda delta:None)
        self.bind_mouse_focus(journal.control,'work',lambda delta:move_work(delta*3))
        handle_journal=journal.control.mouse_handler
        def journal_mouse(event):
            result=handle_journal(event)
            if event.button==MouseButton.RIGHT and event.event_type==MouseEventType.MOUSE_UP and self.view=='dns_rows' and not self.running and not self.retry_running:
                journal.buffer.exit_selection()
                doc=journal.buffer.document
                journal.buffer.cursor_position=doc.translate_row_col_to_index(max(0,min(len(doc.lines)-1,event.position.y)),0)
                if self.selected_query():self.app.exit(result='row_actions')
                return None
            return result
        journal.control.mouse_handler=journal_mouse
        kb=KeyBindings(); focused=Condition(lambda:self.app.layout.has_focus(menu)); work_focused=Condition(lambda:self.app.layout.has_focus(journal.control)); stats_focused=Condition(lambda:self.app.layout.has_focus(stats))
        @kb.add('up',filter=focused)
        def up(event): self.move_menu(-1)
        @kb.add('down',filter=focused)
        def down(event): self.move_menu(1)
        @kb.add('left',filter=focused)
        def collapse(event): self.toggle_section(collapse=True)
        @kb.add('right',filter=focused)
        def expand(event): self.toggle_section(collapse=False)
        for number,key in enumerate(SECTIONS,1):
            def jump(event,key=key):
                self.index=next(i for i,(k,_) in enumerate(MENU) if k==key); self.focus_panel('menu')
            kb.add('escape',str(number))(jump)
        @kb.add('home',filter=focused)
        def home(event): self.index=self.visible_menu()[0]
        @kb.add('end',filter=focused)
        def end(event): self.index=self.visible_menu()[-1]
        @kb.add('pageup',filter=focused)
        def pgup(event): self.move_menu(-10)
        @kb.add('pagedown',filter=focused)
        def pgdown(event): self.move_menu(10)
        @kb.add('enter',filter=focused)
        def enter(event): self.activate()
        @kb.add(' ',filter=focused)
        def space(event):
            if MENU[self.index][0] in BOOLEANS or MENU[self.index][0] in self.collapsed: self.activate()
        @kb.add('tab')
        def tab(event):
            names=list(self.panel_controls); self.maximized=False; self.focus_panel(names[(names.index(self.focus_current())+1)%len(names)])
        @kb.add('s-tab')
        def back(event):
            names=list(self.panel_controls); self.maximized=False; self.focus_panel(names[(names.index(self.focus_current())-1)%len(names)])
        @kb.add('up',filter=work_focused)
        def work_up(event): move_work(-1)
        @kb.add('down',filter=work_focused)
        def work_down(event): move_work(1)
        @kb.add('pageup',filter=work_focused)
        def work_pgup(event): move_work(-max(1,(journal.window.render_info.window_height if journal.window.render_info else 10)-1))
        @kb.add('pagedown',filter=work_focused)
        def work_pgdown(event): move_work(max(1,(journal.window.render_info.window_height if journal.window.render_info else 10)-1))
        @kb.add('home',filter=work_focused)
        def work_home(event): self.follow_log=False; journal.buffer.cursor_position=0
        @kb.add('end',filter=work_focused)
        def work_end(event): self.follow_log=True; journal.buffer.cursor_position=len(journal.text)
        @kb.add('enter',filter=work_focused & Condition(lambda:self.view=='dns_rows'))
        def details(event):
            row=journal.buffer.document.cursor_position_row
            if row<len(self.table_rows):self.detail_query=self.table_rows[row]; self.switch_view('detail')
        @kb.add('enter',filter=stats_focused)
        def stats_enter(event): self.switch_view('results'); self.focus_panel('work')
        @kb.add('f12')
        def maximize(event):
            self.maximized=not self.maximized
            if self.maximized:self.focus_panel('work')
        @kb.add('c-r',filter=work_focused)
        def retry(event): self.start_retry(False)
        @kb.add('c-t',filter=work_focused)
        def retry_all(event): self.start_retry(True)
        @kb.add('c-y',filter=work_focused)
        def copy_row(event): self.copy_selected()
        @kb.add('c-e',filter=work_focused)
        def export(event):
            if not self.running and not self.retry_running and self.selected_query(): event.app.exit(result='export_row')
        @kb.add('f11',filter=work_focused)
        def actions(event):
            if not self.running and not self.retry_running and self.selected_query():event.app.exit(result='row_actions')
        @kb.add('c-left')
        def narrow(event): self.menu_width=max(29,self.menu_width-4)
        @kb.add('c-right')
        def widen(event): self.menu_width=min(68,self.menu_width+4)
        @kb.add('c-l',filter=work_focused)
        def follow(event):
            if self.view=='log':self.follow_log=not self.follow_log; journal.buffer.cursor_position=len(journal.text) if self.follow_log else journal.buffer.cursor_position
        @kb.add('c-d')
        def favorite(event):
            if not self.running: self.toggle_favorite()
        @kb.add('c-p')
        def find_setting(event):
            if not self.running and not self.retry_running:event.app.exit(result='find_setting')
        @kb.add('f5')
        def start(event): self.collapsed.discard('run'); self.index=0; self.activate()
        @kb.add('f6')
        def watch(event): self.collapsed.discard('run'); self.index=1; self.activate()
        @kb.add('f8')
        def stop(event): self.stop.set(); self.schedule_tasks.cancel(); self.status='Остановка после текущего запроса/цикла' if self.running or self.retry_running or self.schedule_tasks.active() else 'Нет активной проверки'
        @kb.add('f2')
        def save(event): self.collapsed.discard('results'); self.index=next(i for i,(k,_) in enumerate(MENU) if k=='save'); self.activate()
        @kb.add('f3')
        def result(event): self.switch_view('results'); self.focus_panel('work')
        @kb.add('f4')
        def logs(event): self.switch_view('log'); self.focus_panel('work')
        @kb.add('f7')
        def groups(event): self.switch_view('groups'); self.focus_panel('work')
        @kb.add('f9')
        def dns_rows(event): self.switch_view('dns_rows'); self.focus_panel('work')
        @kb.add('c-f')
        def filter_rows(event):
            if not self.running and not self.retry_running: event.app.exit(result='filter_rows')
        @kb.add('c-s')
        def sort_rows(event):
            row=journal.buffer.document.cursor_position_row
            if self.view=='dns_rows' and row<len(self.table_rows): self.keep_table_row=self.table_rows[row]
            self.sort_mode={'latency':'provider','provider':'status','status':'latency'}.get(self.sort_mode,'latency'); self.switch_view('dns_rows'); self.focus_panel('work')
        @kb.add('f1')
        def help_key(event): self.switch_view('help'); self.focus_panel('work')
        @kb.add('f10')
        @kb.add('escape')
        @kb.add('c-c')
        def quit(event):
            if self.view=='detail' and event.key_sequence[-1].key=='escape': self.switch_view('dns_rows'); self.focus_panel('work'); return
            if self.retry_running: self.stop.set(); self.status='Остановка после текущего запроса; повторите выход после завершения'
            elif self.running: self.stop.set(); self.status='Остановка после текущего цикла; повторите выход после завершения'
            elif self.schedule_tasks.active(): self.schedule_tasks.cancel(); self.status='Расписание останавливается; повторите выход после завершения'
            else: event.app.exit(result='quit')
        def frame(body, title, control, **kwargs):
            f=Frame(body,title=lambda:[('class:value',('● ' if self.app and self.app.layout.has_focus(control) else '○ ')+title)],**kwargs)
            f.container.style=lambda:'class:frame class:focus' if self.app and self.app.layout.has_focus(control) else 'class:frame'
            return f
        def tabs(extra=False):
            result=[]
            for key,title in ([('icmp','ICMP'),('tcp','TCP'),('http','HTTP'),('tls','TLS'),('network','Сеть'),('retry','Повтор'),('benchmark','Замеры')] if extra else [('log','F4 Журнал'),('results','F3 Сводка'),('groups','F7 Группы'),('dns_rows','F9 DNS'),('catalog','Каталог'),('help','F1 Справка')]):
                def click(event,key=key):
                    if event.event_type==MouseEventType.MOUSE_UP:
                        self.switch_view(key); self.focus_panel('work'); return None
                    return NotImplemented
                result.append(('class:active' if self.view==key else 'class:value',' '+title+' ',click))
            return result
        def context():
            if self.focus_current()=='work':
                hints={'dns_rows':'↑↓ — строка; Enter — карточка; клик по заголовку — сортировка; Ctrl+F — фильтр; F11 — действия; Ctrl+R/T — повтор; Ctrl+Y — IP.','detail':'Esc — вернуться к таблице DNS; F11 — действия; Ctrl+R/T — повтор; Ctrl+Y — IP.','retry':'Повтор не изменяет основной отчёт. F9 — вернуться к DNS.', 'benchmark':'Медиана и p95 по успешным ответам. F8 — остановить, F9 — DNS.', 'log':'↑↓ / колесо — просмотр; End — следить за журналом; Ctrl+L — пауза/возобновление.'}
                return [('class:value',' Рабочая область'+(' · автопрокрутка '+('ВКЛ' if self.follow_log else 'ПАУЗА') if self.view=='log' else '')+'\n'),('class:muted',' '+hints.get(self.view,'↑↓ / PgUp / PgDn — прокрутка; Tab — следующее окно.')+'\n '+self.status)]
            if self.focus_current()=='stats':return [('class:value',' Статистика\n'),('class:muted',' Enter — подробная сводка. Во время проверки группы и задержки предварительные.')]
            key,title=MENU[self.index]; value=self.cfg.get(key,'')
            if key in BOOLEANS: value='ВКЛ' if (not value if key in ('NoPing','NoSave') else value) else 'ВЫКЛ'
            if isinstance(value,list): value=', '.join(map(str,value))
            return [('class:value',' '+title+(' · '+str(value) if value!='' else '')+'\n'),('class:muted',' '+ui_help.hint(key))]
        def header_text():
            labels=[('provider',f'{"Резолвер":21}'),('transport',f'{"Прот.":5}'),('type',f'{"Тип":5}'),('status',f'{"Статус":12}'),('latency',f'{"мс":>9}'),('ip','IP')]
            result=[('class:section','  № ')]
            for key,label in labels:
                def click(event,key=key):
                    if event.event_type==MouseEventType.MOUSE_UP:
                        row=journal.buffer.document.cursor_position_row
                        if row<len(self.table_rows): self.keep_table_row=self.table_rows[row]
                        self.sort_mode=key; self.switch_view('dns_rows'); self.focus_panel('work'); return None
                    return NotImplemented
                result.append(('class:active' if key==self.sort_mode else 'class:section',label+' ',click))
            result.append(('class:section',f'| {len(self.table_rows)}/{len(self.snapshot_queries())}'))
            # Шапка следует за горизонтальной прокруткой таблицы.
            offset=journal.window.horizontal_scroll; visible=[]
            for fragment in result:
                text=fragment[1]
                if offset>=len(text):offset-=len(text); continue
                visible.append((fragment[0],text[offset:],*fragment[2:])); offset=0
            return visible
        header=FormattedTextControl(header_text)
        self.bind_mouse_focus(header,'work',lambda delta:move_work(delta*3)); self.header_control=header
        # Узкая граница захватывает перетаскивание без смены активной панели.
        dragging=[False]
        def gutter_mouse(event):
            if event.event_type==MouseEventType.MOUSE_DOWN and event.button==MouseButton.LEFT:
                dragging[0]=True;return None
            return NotImplemented
        gutter=FormattedTextControl(lambda:[('class:value','│\n'*max(1,self.app.output.get_size().rows-3),gutter_mouse)])
        self.gutter_control=gutter
        def after_render(app):
            import ui_resize
            ui_resize.attach(app,self,gutter,dragging)
        root=HSplit([Window(FormattedTextControl(f' DNS CHECKER {self.engine.VERSION}  •  ЦЕНТР СЕТЕВОЙ ДИАГНОСТИКИ ',style='class:title'),height=1),VSplit([ConditionalContainer(frame(menu_window,'Управление',menu,width=lambda:Dimension.exact(min(self.menu_width,max(16,(self.app.output.get_size().columns if self.app else 120)-35)))),Condition(lambda:not self.maximized)),ConditionalContainer(Window(gutter,width=1,always_hide_cursor=True),Condition(lambda:not self.maximized)),HSplit([ConditionalContainer(frame(Window(stats,height=8,wrap_lines=True),'Статистика',stats),Condition(lambda:not self.maximized)),Window(FormattedTextControl(tabs),height=1),Window(FormattedTextControl(lambda:tabs(True)),height=1),frame(HSplit([ConditionalContainer(Window(header,height=1,wrap_lines=False),Condition(lambda:self.view=='dns_rows')),VSplit([journal,Window(scroll_control,width=1,always_hide_cursor=True)])]),'Рабочая область',journal),Frame(Window(FormattedTextControl(context),height=4,wrap_lines=True),title='Подсказка')])]),Window(FormattedTextControl(' ↑↓/PgUp/PgDn выбор · Tab/Shift+Tab окна · ←→ разделы · Alt+1…5 · F5 запуск · F6 мониторинг\n F1 помощь · F2 сохранить · F8 стоп · F10 выход · Ctrl+F фильтр · Ctrl+S сортировка · F11 действия · F12 разворот · │ изменить ширину ',style='class:muted'),height=2)])
        self.app=Application(layout=Layout(root,focused_element=self.panel_controls.get(self.focus_name,menu)),key_bindings=kb,style=self.style,full_screen=True,mouse_support=True,before_render=refresh,after_render=after_render,refresh_interval=.25,input=input,output=output)
        return self.app

    @staticmethod
    def clean(value):
        return ''.join(c if c.isprintable() else ' ' for c in str(value))

    def edit(self,key):
        cfg=self.cfg; e=self.engine
        if key in ('favorites','recent'):
            names=self.favorite_domains if key=='favorites' else self.recent_domains
            title='Избранные домены' if key=='favorites' else 'Недавние домены'
            if not names:
                self.run_dialog(message_dialog(title=title,text='Пока нет записей. Ctrl+D добавляет текущий домен в избранное; история пополняется при запуске проверки.',ok_text='Закрыть',style=self.style)); return True
            value=self.run_dialog(radiolist_dialog(title=title,text='Выберите домен стрелками и подтвердите. Проверка не запускается автоматически.',values=[(x,x) for x in names],default=cfg['Domain'] if cfg['Domain'] in names else names[0],ok_text='Выбрать',cancel_text='Отмена',style=self.style))
            if value is not None:update_value(cfg,'Domain',value,e)
            return True
        if key=='find_setting':
            text=self.run_dialog(input_dialog(title='Поиск параметра',text='Часть названия или ключа. Например: тайм-аут, DNS, IPv4, HTTP.',ok_text='Найти',cancel_text='Отмена',style=self.style))
            if text is None:return True
            matches=[(i,title) for i,(k,title) in enumerate(MENU) if text.casefold() in (k+' '+title).casefold()]
            if not matches:self.status='Параметры не найдены'; return True
            value=self.run_dialog(radiolist_dialog(title='Результаты поиска',text='Выберите параметр. Enter — подтверждение; Esc — отмена.',values=matches,ok_text='Перейти',cancel_text='Отмена',style=self.style))
            if value is not None:
                self.index=value; self.collapsed.discard(self.section_for(value)); self.focus_name='menu'
            return True
        if key=='filter_rows':
            value=self.run_dialog(input_dialog(title='Фильтр DNS',text='Имя DNS, IP, статус или транспорт. Пример: TIMEOUT, Google, 8.47.69.0. Пусто — все.',default=self.filter_text,ok_text='Применить',cancel_text='Отмена',style=self.style))
            if value is not None: self.filter_text=value; self.switch_view('dns_rows')
            return True
        if key=='quit':
            if self.schedule_tasks.active():
                self.schedule_tasks.cancel(); self.status='Расписание останавливается; повторите выход после завершения'; return True
            dirty=self.catalog_change is not None or self.cfg!=self.saved_cfg or (self.favorite_domains,self.recent_domains)!=self.saved_domains or self.profiles!=self.saved_profiles
            return not self.run_dialog(yes_no_dialog(title='Выход из DNS Checker',text='Выйти?'+(' Несохранённые настройки будут потеряны.' if dirty else ''),yes_text='Выйти',no_text='Остаться',style=self.style),safe_exit=True)
        if key=='save':
            path=e.ROOT/'config.local.json'; old=json.loads(path.read_text(encoding='utf-8-sig')) if path.exists() else {}
            keys={k for k,_ in MENU if k in cfg}; keys.update(('TcpOnly','UITheme','ExpectedSystemDNS')); old.update({k:cfg[k] for k in keys}); old.update(FavoriteDomains=self.favorite_domains,RecentDomains=self.recent_domains,UIProfiles=self.profiles)
            if self.catalog_change=='override':old['Resolvers']=cfg['Resolvers']
            elif self.catalog_change=='reset':old.pop('Resolvers',None)
            tmp=path.with_suffix('.json.tmp'); tmp.write_text(json.dumps(old,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); tmp.replace(path); self.status='Личные настройки сохранены'; self.saved_cfg=dict(cfg); self.saved_domains=(list(self.favorite_domains),list(self.recent_domains)); self.saved_profiles=copy.deepcopy(self.profiles); self.catalog_change=None; return True
        if key=='incidents':
            path=e.Path(cfg['Database'])
            if not path.is_file():raise ValueError('Нет базы SQLite')
            rows=observability.Store(path).incidents(100,domain=cfg['Domain'])
            self.view='db';self.view_lines=['СОБЫТИЯ DNS · наблюдения, не доказанные аварии',*json.dumps(rows,ensure_ascii=False,indent=2).splitlines()];self.focus_name='work';return True
        if key=='catalog_audit':
            from catalog_audit import audit
            probe=self.run_dialog(radiolist_dialog(title='Аудит каталога',text='Без сети: проверка структуры. Сеть: один запрос example.com на каждый включённый DNS (включая ISP). Каталог не меняется.',values=[(False,'Только структура'),(True,'Структура и доступность')],ok_text='Проверить',cancel_text='Отмена',style=self.style))
            if probe is None:return True
            snapshot=copy.deepcopy(cfg)
            self.start_lab('Аудит DNS',lambda:['АУДИТ DNS',*json.dumps(audit(snapshot,e,probe,self.stop),ensure_ascii=False,indent=2).splitlines()]);return True
        if key=='local_network':
            from local_network import inventory
            self.start_lab('Локальная сеть',lambda:['ЛОКАЛЬНАЯ СЕТЬ',*json.dumps(inventory(),ensure_ascii=False,indent=2).splitlines()]);return True
        if key=='ops_center':
            import operations_center_ui
            return operations_center_ui.action(self)
        if key=='schedule_ui':
            import schedule_ui
            return schedule_ui.action(self)
        if key=='lab_result':
            self.view='lab';self.view_lines=self.lab_results.get('lab',['Нет лабораторных результатов.']);self.focus_name='work';return True
        if key=='task_status':
            self.view='task_status'; self.view_lines=self.workspace_text().splitlines();self.focus_name='work';return True
        if key=='next_tools':
            import next_ui
            return next_ui.action(self)
        if key in lab_ui.ACTIONS and key!='benchmark':return lab_ui.action(self,key)
        if key=='benchmark':
            self.view=key; self.view_lines=lab.benchmark_lines(self.benchmark_rows,e,self.benchmark_total,self.benchmark_domain); return True
        if key in ('icmp','tcp','http','tls','network'):
            self.view=key; self.view_lines=ui_tools.table_view(self.report,key,e); return True
        if key=='retry':
            self.view=key; self.view_lines=['ПОВТОРНЫЕ ЗАПРОСЫ — '+self.retry_domain,'Отдельное измерение: исходный отчёт не изменяется.','']+e.table(self.retry_rows,('Provider','Transport','Type','Status','DNS_ms','Records')).splitlines(); return True
        if key in ('profile_save','profile_load','history_db','compare_db','export_row','row_actions'):
            return self.extra_action(key)
        if key=='dns_rows':
            self.view='dns_rows'; rows=self.snapshot_queries()
            filtered=[q for q in rows if self.filter_text.casefold() in str(q).casefold()]
            if self.sort_mode=='latency': filtered.sort(key=lambda q:(q['Status']!='OK',q['DNS_ms']))
            elif self.sort_mode=='provider': filtered.sort(key=lambda q:q['Provider'].casefold())
            elif self.sort_mode=='transport': filtered.sort(key=lambda q:(q.get('ActualTransport',q.get('Transport','')),q['Provider']))
            elif self.sort_mode=='type': filtered.sort(key=lambda q:(q['Type'],q['Provider']))
            elif self.sort_mode=='ip': filtered.sort(key=lambda q:(tuple(sorted(q['Records'])),q['Provider']))
            else: filtered.sort(key=lambda q:(q['Status'],q['Provider']))
            self.table_rows=filtered
            self.view_lines=[f"{i:3} {self.clean(q['Provider'])[:21]:21} {self.clean(q.get('ActualTransport',q.get('Transport','')))[:5]:5} {q['Type']:5} {q['Status']:12} {q['DNS_ms']:9.3f}  {', '.join(q['Records'])}" for i,q in enumerate(filtered,1)] or ['Нет результатов для выбранного фильтра.']
            return True
        if key=='detail':
            self.view='detail'; q=self.detail_query or {}; records=q.get('Records',{}); details=[('Резолвер',q.get('Provider')),('DNS',q.get('DNS')),('Адрес назначения',q.get('Endpoint')),('Тип',q.get('Type')),('Транспорт',q.get('ActualTransport',q.get('Transport'))),('Статус',q.get('Status')),('Задержка, мс',q.get('DNS_ms')),('Попыток',q.get('Attempts')),('Флаг AD',q.get('AD')),('CNAME',q.get('CNAME')),('Ошибка',q.get('Error'))]
            self.view_lines=['ПОДРОБНОСТИ DNS-ЗАПРОСА','']+[f'{label:20} {self.clean(value) if value is not None else "—"}' for label,value in details]+['','IP / TTL']+[f'  {ip}  ·  {ttl} с' for ip,ttl in records.items()]
            for ip in records:
                row=next((r for r in self.report.get('UniqueIPs',[]) if r['IP']==ip),None)
                if row:self.view_lines.append(f'  {ip} | ICMP: {row.get("Ping")} | RTT: {row.get("RTT_ms")} мс | потери: {row.get("Loss_pct")}%')
            self.view_lines+=['','Esc — вернуться к DNS-таблице.']; return True
        if key=='groups':
            self.view='groups'; data=self.agreement(); self.view_lines=['ГРУППЫ ОПРЕДЕЛЁННЫХ DNS-ОТВЕТОВ','Доля среди определённых ответов каждого типа; большинство не является доказательством правильности.','']
            if not self.snapshot_queries(): self.view_lines.append('Пока нет завершённых запросов.')
            elif self.running and not self.report: self.view_lines.append('Предварительные данные: проверка продолжается.')
            for r in data.get('Groups',[]):
                self.view_lines += [f'{r["Type"]} | {r["Status"]} | {r["Count"]} ответов ({r["Share"]}%) | {r["Resolvers"]} резолверов', ', '.join(r['IPs']) or 'Нет адресов']
                self.view_lines += [f'  {m["Provider"]} / {m["Transport"]} | {m["DNS"]} | TTL: {m["TTL"]}' for m in r['Members']]+['']
            self.view_lines.append('Неопределённые ответы: '+str(data.get('Unknown',{}))); return True
        if key=='results':
            self.view='results'
            if not self.report: self.view_lines=['Сначала запустите диагностику.']; return True
            s=self.report['Summary']; total=max(1,s['Queries']); lines=['РАСПРЕДЕЛЕНИЕ ОТВЕТОВ']
            for state,n in sorted(s['StatusCounts'].items()): lines.append(f'{state:16} {"█"*round(n/total*30)} {n}')
            lines+=['','БЫСТРЫЕ DNS (мс)']; ranks=self.report.get('Ranking',[]); mx=max([1]+[r['DNS_ms'] for r in ranks])
            for r in ranks: lines.append(f'{r["Provider"]} / {r["Transport"]}: {r["DNS_ms"]} мс '+ '█'*max(1,round(r['DNS_ms']/mx*24)))
            lines+=['','УНИКАЛЬНЫЕ IP',e.table(self.report.get('UniqueIPs',[]),('IP','Resolvers','Ping','RTT_ms','Loss_pct')),'','ОЦЕНКА']
            lines += [f'{r["Level"]}: {r["Finding"]} {r["Action"]}' for r in self.report.get('Assessment',[])]
            self.view_lines=lines; return True
        if key=='catalog':
            self.view='catalog'; self.view_lines=['ПОЛНЫЙ КАТАЛОГ · редактирование через меню','']+e.table([{**r,'Enabled':'ВКЛ' if r.get('Enabled',True) else 'ВЫКЛ'} for r in cfg['Resolvers']],('Enabled','Group','Name','DNS','DoH','DoT')).splitlines(); return True
        if key=='help':
            self.view='help'; self.view_lines=['F1 справка · F3 сводка · F4 журнал · F7 группы · F9 DNS · Ctrl+F фильтр · Ctrl+S сортировка · F6 мониторинг · F8 стоп · F10 выход.','Стрелки — выбор пункта; Enter — действие; Tab / Shift+Tab — переход между окнами; Alt+1…5 — разделы меню.','Мышь и клавиатура используют единый фокус. ←/→ в меню — свернуть/развернуть раздел; Ctrl+←/→ — ширина меню. End — автопрокрутка журнала, Ctrl+L — пауза. Enter в таблице DNS — подробности.','F11 — действия выбранной строки (также правая кнопка мыши, если терминал передаёт её); F12 — развернуть рабочую область. Ctrl+R — повтор запроса, Ctrl+T — все доступные транспорты, Ctrl+Y — копировать IP, Ctrl+E — экспорт CSV.', 'F11 — бенчмарк и история задержек выбранного DNS. Мастер диагностики, редактор каталога, темы, DNS64 и аудит системных DNS — в меню.', 'Расширенные записи, MTU IPv4, NAT Loopback и очередь доставки доступны в меню.','Вкладки ICMP, TCP, HTTP, TLS, Сеть и Повтор — отдельные результаты. Профили и история SQLite доступны из меню.', 'Esc во время мониторинга — остановка после текущей проверки.','Ctrl+D — добавить или убрать домен в избранном; Ctrl+P — поиск параметра; F2 — сохранить избранное и историю локально.','Коды DNS (OK, NXDOMAIN и др.) сохраняются в отчётах для совместимости.','Различия DNS не доказывают перехват. Отсутствие ping не означает недоступность сервиса.','Справка по CLI: --help; инструкции: docs/ru/.']; return True
        choices={'Group':e.GROUPS,'Type':e.TYPES,'Transport':e.TRANSPORTS,'RouteMode':('Traceroute','MTR'),'preset':('Быстрая','Полная','DDNS')}
        title=dict(MENU).get(key,key)
        if key in choices:
            v=self.run_dialog(radiolist_dialog(title=title,text=ui_help.hint(key),values=[(x,x) for x in choices[key]],default=cfg.get(key),ok_text='Выбрать',cancel_text='Отмена',style=self.style))
            if v is None:return True
            if key=='preset':
                cfg.update(Transport='All' if v=='Полная' else 'Auto',TcpOnly=False,Authoritative=v!='Быстрая',Interception=v=='Полная',NoPing=v=='Быстрая')
                if v=='DDNS': cfg['History']=True
            else:update_value(cfg,key,v,e)
        else:
            current=cfg[key]; current=','.join(map(str,current)) if isinstance(current,list) else str(current)
            v=self.run_dialog(input_dialog(title=title,text=ui_help.hint(key),default=current,validator=Validator.from_callable(lambda v: self.valid_value(key,v),error_message='Некорректное значение — см. пояснение выше',move_cursor_to_end=True),ok_text='Применить',cancel_text='Отмена',style=self.style))
            if v is not None:update_value(cfg,key,v,e)
        return True

    def selected_query(self):
        if self.view=='detail':return self.detail_query
        if self.view!='dns_rows' or not hasattr(self,'journal'):return None
        row=self.journal.buffer.document.cursor_position_row
        return self.table_rows[row] if row<len(self.table_rows) else None

    def copy_selected(self):
        row=self.selected_query()
        if not row:return
        text='\n'.join(row.get('Records',{})) or row.get('DNS','')
        self.clipboard_text=text
        backend=ui_tools.copy_text(text)
        self.status='IP скопированы: '+backend if backend else 'Системный буфер недоступен; IP сохранены во внутреннем буфере, F11 — просмотр'
        self.app.invalidate()

    def start_retry(self, all_transports):
        if self.running or self.retry_running or self.tasks.active():return
        row=self.selected_query()
        if not row or not self.scan_cfg:return
        try:jobs=ui_tools.retry_jobs(self.scan_cfg,self.scan_servers,row,all_transports)
        except ValueError as exc:self.status=str(exc); return
        cfg=copy.deepcopy(self.scan_cfg); self.retry_domain=cfg['Domain']; self.retry_rows=[]; self.retry_running=True; self.stop.clear(); self.status='Повтор DNS выполняется'; self.switch_view('retry'); self.focus_panel('work')
        def task():
            try:
                for r,k,t in jobs:
                    if self.stop.is_set():break
                    q=self.engine.query(cfg,r,k,t)
                    with self.lock:
                        if self.stop.is_set():break
                        self.retry_rows.append(q);self.revision+=1
                    self.app.invalidate()
                self.status='Повтор DNS остановлен' if self.stop.is_set() else 'Повтор DNS завершён'
            except Cancelled as exc:self.tasks.fail(exc);self.status='Повтор DNS остановлен'
            except Exception as exc:self.tasks.fail(exc); self.status='Ошибка повторного запроса: '+type(exc).__name__
            finally:self.retry_running=False; self.app.invalidate()
        self.tasks.start(self.status, task)

    def start_lab(self,title,work,view='lab'):
        """Фоновая лаборатория не меняет основной отчёт и общий фокус."""
        if self.running or self.retry_running or self.tasks.active():return
        self.stop.clear(); self.retry_running=True; self.status=title+' выполняется'; self.view=view; self.view_lines=[self.status]; self.lab_results[view]=[self.status]; self.focus_name='work'
        def task():
            try:
                result=work()
                with self.lock:
                    if self.stop.is_set():raise Cancelled('Проверка остановлена')
                    self.lab_results[view]=result
                    if self.view==view:self.view_lines=result
                    self.revision+=1
                self.status=title+' завершён'
            except Cancelled as exc:
                self.tasks.fail(exc);self.status=title+' остановлен'
                with self.lock:
                    self.lab_results[view]=[self.status]
                    if self.view==view:self.view_lines=[self.status]
                    self.revision+=1
            except Exception as exc:self.tasks.fail(exc);self.status=title+': '+self.clean(str(exc))
            finally:
                self.retry_running=False
                if self.app:self.app.invalidate()
        self.tasks.start(self.status, task)

    def extra_action(self,key):
        cfg=self.cfg; e=self.engine
        def choose(title, text, values):
            return self.run_dialog(radiolist_dialog(title=title,text=text,values=values,ok_text='Выбрать',cancel_text='Отмена',style=self.style))
        if key=='profile_save':
            import observability
            name=self.run_dialog(input_dialog(title='Сохранить профиль',text='Имя без пробелов, например home, vpn, router. F2 записывает профили в личный конфиг.',validator=Validator.from_callable(lambda v:bool(observability.NAME.fullmatch(v))),ok_text='Сохранить',cancel_text='Отмена',style=self.style))
            if name is not None:
                if name in self.profiles and not self.run_dialog(yes_no_dialog(title='Замена профиля',text='Перезаписать '+name+'?',yes_text='Да',no_text='Остаться',style=self.style),safe_exit=True):return True
                if name not in self.profiles and len(self.profiles)>=50:raise ValueError('Максимум 50 профилей')
                self.profiles[name]=ui_tools.profile_snapshot(cfg); self.status='Профиль сохранён в памяти; F2 — записать'
            return True
        if key=='profile_load':
            if not self.profiles:self.status='Нет сохранённых профилей'; return True
            name=choose('Профили','Выберите набор настроек. Диагностика не запускается автоматически.',[(k,k) for k in sorted(self.profiles)])
            if name is not None:
                new,_=ui_tools.validated({**cfg,**copy.deepcopy(self.profiles[name])},e); self.cfg=new; self.status='Профиль загружен: '+name
            return True
        if key=='export_row':
            row=self.selected_query()
            if row:
                domain=(self.scan_cfg or {}).get('Domain',self.report.get('Summary',{}).get('Domain',cfg['Domain']))
                path=ui_tools.export_query(e.ROOT,row,domain,e); self.status='CSV: '+str(path)
            return True
        if key=='row_actions':
            row=self.selected_query()
            if not row:return True
            action=choose('Действия DNS',self.clean(row.get('Provider','')), [('copy','Копировать полученные IP'),('show','Просмотр внутреннего буфера'),('export','Экспорт строки CSV'),('repeat','Повторить запрос'),('all','Все доступные транспорты'),('bench','Бенчмарк задержек'),('hist','График истории задержек')])
            if action=='copy':self.copy_selected()
            elif action=='show':self.run_dialog(message_dialog(title='Внутренний буфер',text=self.clipboard_text or 'Пусто',ok_text='Закрыть',style=self.style))
            elif action=='export':self.extra_action('export_row')
            elif action in ('repeat','all'):self.start_retry(action=='all')
            elif action in ('bench','hist'):lab_ui.action(self,'benchmark' if action=='bench' else 'latency_history')
            return True
        import observability
        path=e.Path(cfg['Database'])
        if not path.is_file():self.status='База отсутствует; включите SQLite и выполните проверку'; return True
        store=observability.Store(path); entries=store.list(limit=100,domain=cfg['Domain'])
        if not entries:self.status='Нет отчётов для текущего домена'; return True
        options=[(r['id'],f"{r['received'][:19]} | {r['agent']} / {r['profile']} | {r['successful']}/{r['queries']}") for r in entries]
        left=choose('История SQLite','Последние 100 отчётов для текущего домена; все агенты и профили.',options)
        if left is None:return True
        data=store.get(left)
        if data is None:raise ValueError('Отчёт удалён')
        if key=='compare_db':
            other=[x for x in options if x[0]!=left]
            if not other:self.status='Нужны два отчёта'; return True
            right=choose('Сравнение отчётов','Выберите второй отчёт того же домена.',other)
            if right is None:return True
            right_report=store.get(right)
            if right_report is None:raise ValueError('Отчёт удалён')
            data=observability.compare_reports(data,right_report)
        self.view='db'; self.view_lines=['ИСТОРИЯ / СРАВНЕНИЕ SQLITE','Текущая диагностика не заменена.','']+json.dumps(data,ensure_ascii=False,indent=2).splitlines(); self.focus_name='work'; return True

    def run_dialog(self, dialog, safe_exit=False):
        # Esc всегда отменяет диалог; подтверждение выхода начинается с безопасной кнопки.
        keys=KeyBindings()
        @keys.add('escape',eager=True)
        def cancel(event): event.app.exit(result=False if safe_exit else None)
        dialog.mouse_support=Condition(lambda:True)
        dialog.key_bindings=merge_key_bindings([dialog.key_bindings,keys])
        if safe_exit:
            for window in dialog.layout.find_all_windows():
                button=getattr(getattr(window.content,'text',None),'__self__',None)
                if getattr(button,'text',None)=='Остаться': dialog.layout.focus(window); break
        return dialog.run()

    def valid_value(self,key,value):
        try: update_value(dict(self.cfg),key,value,self.engine); return True
        except (ValueError,TypeError,UnicodeError): return False

    def run(self):
        while True:
            action=self.build().run()
            if action is None: raise EOFError('Интерфейс завершился без команды пользователя')
            self.focus_name=self.focus_current(); self.view_positions[self.view]=self.journal.buffer.cursor_position
            try:
                if not self.edit(action):return 0
            except (ValueError,OSError,UnicodeError) as exc:
                message_dialog(title='Ошибка',text=str(exc),ok_text='Закрыть',style=self.style).run()
