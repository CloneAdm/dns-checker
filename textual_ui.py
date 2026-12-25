"""Полноэкранный интерфейс Textual: клавиатура, мышь, вкладки и фоновая диагностика."""
import json
import threading
from pathlib import Path
from rich.text import Text
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Header, Footer, Label, Input, Select, Switch, Button, DataTable, RichLog, Static, ProgressBar, TabbedContent, TabPane
from textual import work
import network_tools
import observability
import ui_help


class CheckerApp(App):
    TITLE='DNS Checker · Центр диагностики (Textual, экспериментальный)'
    CSS='''
    Screen { background: #101923; }
    #settings { width: 36; border: round #437b90; padding: 0 1; }
    #workspace { width: 1fr; }
    #settings Input, #settings Select { margin-bottom: 1; }
    #settings Label { color: #92d5e5; }
    #settings:focus-within { border: round #56e2ed; }
    #workspace:focus-within { border: round #56e2ed; }
    #settings Switch { height: 3; }
    .toggle { height: 3; }
    .toggle Label { width: 1fr; }
    #stats { border: round #437b90; height: 5; padding: 0 1; color: #b7edf3; }
    #progress { height: 2; }
    #journal, #details, #history { height: 1fr; border: round #437b90; }
    #actions, #history_actions { height: 3; }
    Button { min-width: 10; margin-right: 1; }
    #actions Button { width: 1fr; min-width: 8; margin-right: 0; }
    DataTable { height: 1fr; }
    TabbedContent { height: 1fr; }
    #help_text { height: auto; padding: 1; }
    '''
    BINDINGS=[('f1','help','Справка'),('f5','start','Проверка'),('f6','watch','Мониторинг'),('f2','save','Сохранить'),('f8','stop','Остановить'),('ctrl+q','quit_safe','Выход'),('ctrl+c','quit_safe','Выход')]
    TOGGLES={'NoPing':'Без ICMP','Authoritative':'Авторитетные NS','Interception':'Аномалии DNS','PublicIP':'Внешний IP','Trace':'DNS Trace','Route':'Маршруты','HTTP':'HTTP и TLS','PinnedHTTPS':'HTTPS к каждому IP','ASN':'ASN и оператор','SQLite':'SQLite','Telegram':'Telegram','Dnssec':'DNSSEC (флаг AD)','History':'История JSON','Html':'HTML-отчёт','NoSave':'Без сохранения'}
    INPUTS=[('Domain','Домен'),('NetworkProfile','Сетевой профиль'),('WANIPv4','WAN IPv4 роутера'),('AgentName','Агент'),('Server','Свои DNS через запятую'),('Ports','TCP-порты'),('ExpectedIPs','Ожидаемые IP'),('Workers','Потоки'),('Count','Количество ICMP'),('TimeoutMs','ICMP, мс'),('DnsTimeoutSeconds','DNS, сек.'),('DnsTries','Попытки DNS'),('ConnectTimeoutMs','TCP, мс'),('NetworkTimeout','Сеть, сек.'),('WatchIntervalSeconds','Интервал, сек.'),('WatchRounds','Циклы (0 — бесконечно)'),('OutputDir','Папка отчётов'),('HTTPURLs','HTTP URL через запятую'),('CollectorURL','Адрес коллектора')]
    NUMBERS={'Workers','Count','TimeoutMs','DnsTimeoutSeconds','DnsTries','ConnectTimeoutMs','NetworkTimeout','WatchIntervalSeconds','WatchRounds'}
    LISTS={'Server','Ports','ExpectedIPs','HTTPURLs'}
    def __init__(self,cfg,engine):
        super().__init__(); self.title=f'DNS Checker {engine.VERSION} · Данные: {ui_help.runtime_mode(cfg)}'; self.cfg=dict(cfg); self.engine=engine; self.stop_event=threading.Event(); self.running=False; self.report={}; self.positive=0; self.selected_history=None; self.baseline=None
    def compose(self)->ComposeResult:
        yield Header()
        with Horizontal():
            with VerticalScroll(id='settings'):
                yield Label('ПАРАМЕТРЫ ПРОВЕРКИ')
                for k,title in self.INPUTS:
                    yield Label(title); value=self.cfg[k]; yield Input(','.join(map(str,value)) if isinstance(value,list) else str(value),id=k)
                for key,label,options in [('Group','Группа',self.engine.GROUPS),('Transport','Транспорт',self.engine.TRANSPORTS),('Type','Тип записи',self.engine.TYPES),('RouteMode','Трассировка',['Traceroute','MTR'])]:
                    yield Label(label); yield Select([(x,x) for x in options],value=self.cfg[key],allow_blank=False,id=key)
                yield Label('Сетевой интерфейс')
                opts=[('Автоматически','')]+[(x['Name'],x['Name']) for x in network_tools.interfaces() if x['Up']]
                yield Select(opts,value=self.cfg['Interface'] if self.cfg['Interface'] in dict((v,k) for k,v in opts) else '',allow_blank=False,id='Interface')
                yield Label('Семейство интерфейса'); yield Select([('IPv4',4),('IPv6',6)],value=self.cfg['InterfaceFamily'],allow_blank=False,id='InterfaceFamily')
                for key,title in self.TOGGLES.items():
                    with Horizontal(classes='toggle'):
                        yield Label(title); yield Switch(self.cfg[key],id=key)
            with Vertical(id='workspace'):
                yield Static('Готово к диагностике',id='stats',markup=False)
                yield ProgressBar(total=1,show_eta=False,id='progress')
                with Horizontal(id='actions'):
                    yield Button('Проверка',id='run',variant='success'); yield Button('Мониторинг',id='watch'); yield Button('Стоп',id='stop',variant='warning'); yield Button('Полная',id='full'); yield Button('Сохранить',id='save')
                with TabbedContent():
                    with TabPane('DNS',id='dns'):
                        yield DataTable(id='results',cursor_type='row',zebra_stripes=True)
                    with TabPane('Журнал',id='log'):
                        yield RichLog(id='journal',markup=False,wrap=True,max_lines=2500)
                    with TabPane('Сеть и оценка',id='network'):
                        yield RichLog(id='details',markup=False,wrap=True,max_lines=4000)
                    with TabPane('История',id='history_tab'):
                        yield DataTable(id='history',cursor_type='row',zebra_stripes=True)
                        with Horizontal(id='history_actions'):
                            yield Button('Обновить',id='refresh'); yield Button('Базовый',id='baseline'); yield Button('Сравнить',id='compare_history'); yield Button('Открыть',id='open_history')
                    with TabPane('Справка',id='help_tab'):
                        with VerticalScroll(id='help_scroll'):
                            yield Static(self.help_text(),id='help_text',markup=False)
        yield Footer()
    def on_mount(self):
        self.query_one('#results',DataTable).add_columns('Резолвер','Тип','Транспорт','Статус','мс','IP')
        self.query_one('#history',DataTable).add_columns('Время UTC','Агент','Профиль','Домен','DNS','ID')
        self.refresh_history()
    def note(self,text): self.query_one('#journal',RichLog).write(Text(str(text)))
    def refresh_history(self):
        table=self.query_one('#history',DataTable); table.clear()
        if not Path(self.cfg['Database']).exists(): return
        try:
            for r in observability.Store(self.cfg['Database']).list(100): table.add_row(r['received'][:19],r['agent'],r['profile'],r['domain'],f"{r['successful']}/{r['queries']}",r['id'])
        except Exception as e: self.note('История: '+str(e))
    def collect(self):
        # Используем тот же валидатор CLI через временный конфиг; не меняем исходный файл.
        import tempfile
        c=dict(self.cfg)
        for key,_ in self.INPUTS:
            value=self.query_one('#'+key,Input).value
            c[key]=int(value) if key in self.NUMBERS else self.engine.split(value) if key in self.LISTS else value
        for key in ('Group','Transport','Type','RouteMode','Interface','InterfaceFamily'): c[key]=self.query_one('#'+key,Select).value
        for key in self.TOGGLES: c[key]=self.query_one('#'+key,Switch).value
        c['TcpOnly']=False; c['TUI']=False; c.pop('PlainTUI',None)
        with tempfile.TemporaryDirectory() as temp:
            from runtime_paths import mutable_config
            p=Path(temp)/'settings.json'; p.write_text(json.dumps(mutable_config(c),ensure_ascii=False),encoding='utf-8')
            try: return self.engine.parse_args(['--config',str(p),'--run'],runtime_context=self.cfg)[0]
            except SystemExit: raise ValueError('Проверьте домен, DNS, порты, профили и числа') from None
    def help_text(self,key=None):
        context='preset' if key=='full' else key
        explanation=ui_help.hint(context) if context in ui_help.HELP else 'Выберите поле параметров или кнопку, затем нажмите F1.'
        state=('Выполняется диагностика: повторный запуск, полная настройка и сохранение недоступны до завершения. F8 — запросить остановку после текущего цикла.'
               if self.running else 'Диагностика не выполняется: F5/F6 — запуск; F8 сейчас не требуется.')
        return '\n\n'.join((f'Контекст: {explanation}', state,
            ui_help.hint('preset'),ui_help.hint('run'),ui_help.hint('watch'),ui_help.hint('save'),ui_help.hint('stop'),
            *ui_help.runtime_summary(self.cfg,self.engine.ROOT),
            'Ctrl+Q — выход; во время работы сначала запрос остановки. Справка не запускает проверку и не меняет настройки.'))
    def action_help(self):
        key=getattr(self.focused,'id',None)
        self.query_one('#help_text',Static).update(self.help_text(key))
        self.query_one(TabbedContent).active='help_tab'
        # A focused control in another tab can reactivate its own pane.
        # Give the help scroll area keyboard focus, so history actions
        # show context and the long help can be read with the keyboard.
        self.query_one('#help_scroll',VerticalScroll).focus()
    def action_save(self):
        if self.running:
            self.notify('Сохранение недоступно до завершения диагностики.',severity='warning'); return
        try:
            from runtime_paths import save_settings
            c=self.collect(); target=save_settings(c,self.engine.ROOT,{k:v for k,v in c.items() if k not in ('Resolvers','TUI','ListInterfaces')}); self.cfg=c; self.notify('Настройки сохранены: '+str(target))
        except (ValueError,OSError) as e: self.notify(str(e),severity='error')
    def action_start(self): self.start_scan(False)
    def action_watch(self): self.start_scan(True)
    def action_stop(self):
        if not self.running:
            self.notify('Нет активной диагностики.'); return
        self.stop_event.set(); self.notify('Остановка после текущего цикла')
    def action_quit_safe(self):
        if self.running: self.action_stop()
        else: self.exit()
    def start_scan(self,watch):
        if self.running:
            self.notify('Диагностика уже выполняется. F8 — остановка после текущего цикла.',severity='warning'); return
        try:
            c=self.collect(); servers=self.engine.select_resolvers(c)
            if not servers: raise ValueError('Не выбраны DNS')
        except ValueError as e: self.notify(str(e),severity='error'); return
        c.update(Watch=watch,Color=False); self.cfg=c; self.stop_event.clear(); self.running=True; self.run_scan(c,servers)
    def action_full(self):
        if self.running:
            self.notify('Полный сценарий недоступен до завершения диагностики.',severity='warning'); return
        self.query_one('#Transport',Select).value='All'
        for k,value in (('Authoritative',True),('Interception',True),('NoPing',False)):
            self.query_one('#'+k,Switch).value=value
        self.notify('Полная DNS-проверка выбрана. Дополнительные сетевые проверки и сохранение не изменены. F5 — запуск.')
    def on_button_pressed(self,event:Button.Pressed):
        key=event.button.id
        if key=='full': self.action_full()
        elif key=='refresh': self.refresh_history()
        elif key in ('baseline','compare_history','open_history'): self.history_action(key)
        else: {'run':self.action_start,'watch':self.action_watch,'stop':self.action_stop,'save':self.action_save}[key]()
    def on_data_table_row_selected(self,event:DataTable.RowSelected):
        if event.data_table.id=='history':
            self.selected_history=str(event.data_table.get_row(event.row_key)[-1]); self.notify('Выбран отчёт '+self.selected_history[:8])
    def history_action(self,key):
        if not self.selected_history: self.notify('Выберите строку истории клавишей Enter или мышью'); return
        try:
            store=observability.Store(self.cfg['Database']); r=store.get(self.selected_history)
            if not r: raise ValueError('Отчёт не найден')
            if key=='baseline': self.baseline=self.selected_history; self.notify('Базовый отчёт: '+self.baseline[:8]); return
            if key=='compare_history':
                if not self.baseline: raise ValueError('Сначала выберите базовый отчёт')
                base=store.get(self.baseline)
                if not base: raise ValueError('Базовый отчёт удалён')
                r=observability.compare_reports(base,r)
            pane=self.query_one('#details',RichLog); pane.clear(); pane.write(Text(json.dumps(r,ensure_ascii=False,indent=2))); self.query_one(TabbedContent).active='network'
        except Exception as e: self.notify(str(e),severity='error')
    def reset_cycle(self,n):
        self.positive=0; self.query_one('#results',DataTable).clear(); self.query_one('#progress',ProgressBar).update(total=n,progress=0); self.query_one('#stats',Static).update('Проверка выполняется…')
    def tick(self,i,n,q):
        status=q['Status']; color='green' if status=='OK' else 'yellow' if status in ('NXDOMAIN','NO_RECORDS') else 'red'
        self.positive+=status=='OK'; self.query_one('#results',DataTable).add_row(Text(q['Provider']),q['Type'],q['Transport'],Text(status,style=color),str(q['DNS_ms']),', '.join(q['Records']))
        self.query_one('#progress',ProgressBar).update(total=n,progress=i); self.query_one('#stats',Static).update(f"Запросов: {i}/{n} · положительных: {self.positive}")
    def show_report(self,r):
        self.report=r; s=r['Summary']; self.query_one('#stats',Static).update(f"Ответов: {s['Successful']}/{s['Queries']} · IP: {s['UniqueIPs']} · группы ответов: {s.get('AnswerGroups','—')} · время: {s['ElapsedSeconds']} с")
        pane=self.query_one('#details',RichLog); pane.clear()
        for a in r.get('Assessment',[]): pane.write(Text(f"{a['Level']} | {a['Check']}: {a['Finding']} {a['Action']}"))
        pane.write(Text(json.dumps(r.get('Network',{}),ensure_ascii=False,indent=2))); self.refresh_history()
    @work(thread=True,exclusive=True)
    def run_scan(self,c,servers):
        previous=[]; rounds=0
        try:
            while not self.stop_event.is_set():
                rounds+=1; self.call_from_thread(self.reset_cycle,len(list(self.engine.jobs_for(c,servers))))
                code,previous=self.engine.scan(c,servers,previous,emit=lambda text:self.call_from_thread(self.note,text),on_query=lambda *a:self.call_from_thread(self.tick,*a),on_report=lambda r:self.call_from_thread(self.show_report,r))
                if code in (2,3,4) or not c['Watch'] or (c['WatchRounds'] and rounds>=c['WatchRounds']): break
                if self.stop_event.wait(c['WatchIntervalSeconds']): break
        except Exception as e: self.call_from_thread(self.note,'Ошибка: '+str(e))
        finally: self.call_from_thread(self.finished)
    def finished(self): self.running=False; self.notify('Диагностика завершена')
