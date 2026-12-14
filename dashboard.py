"""Полноэкранная консоль: настройки, диагностика, журнал и статистика."""
import json
import threading
import ipaddress
import tempfile
import contextlib
import io
import ui_help
from prompt_toolkit import Application
from prompt_toolkit.filters import Condition
from prompt_toolkit.key_binding import KeyBindings, merge_key_bindings
from prompt_toolkit.layout import Layout, HSplit, VSplit, Window, FormattedTextControl
from prompt_toolkit.layout.dimension import Dimension
from prompt_toolkit.mouse_events import MouseEventType
from prompt_toolkit.shortcuts import input_dialog, radiolist_dialog, message_dialog, yes_no_dialog
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import Frame, TextArea
from prompt_toolkit.document import Document
from prompt_toolkit.data_structures import Point
from prompt_toolkit.lexers import Lexer
from prompt_toolkit.validation import Validator
import re

STYLE = Style.from_dict({'': 'bg:#101923 #e4edf5', 'frame.border':'#46788e', 'frame.label':'#73d9e9 bold', 'title':'bg:#15364b #b3f4ff bold', 'active':'bg:#28647d #ffffff bold', 'item':'#b8d3e0', 'good':'#80e3a2 bold', 'warn':'#ffd078 bold', 'bad':'#ff9696 bold', 'muted':'#91a7b7', 'dialog':'bg:#15364b #e4edf5', 'button.focused':'bg:#28647d #ffffff bold', 'focus frame.border':'#56e2ed bold', 'focus frame.label':'#b3f4ff bold', 'selected':'bg:#20445a #e4edf5', 'section':'bg:#172c3e #72c4d4 bold', 'value':'#75d9ff bold', 'off':'#ffb59e', 'button':'bg:#253d50 #d8e9f3', 'dialog.body':'bg:#15364b #e4edf5', 'dialog shadow':'bg:#0b1119'})
MENU = [('run','Запустить диагностику'),('watch','Мониторинг DDNS'),('stop','Остановить мониторинг'),('preset','Сценарий проверки'),('Domain','Домен'),('Group','Группа DNS'),('Type','Тип записей'),('Transport','Транспорт DNS'),('Server','Свои DNS'),('Ports','TCP-порты'),('ExpectedIPs','Ожидаемые IP'),('Workers','Потоки'),('Count','Количество ping'),('TimeoutMs','Тайм-аут ping, мс'),('DnsTimeoutSeconds','Тайм-аут DNS, с'),('DnsTries','Попытки DNS'),('ConnectTimeoutMs','Тайм-аут TCP, мс'),('NoPing','ICMP'),('Authoritative','Авторитетные NS'),('Interception','Аномалии DNS'),('Dnssec','DNSSEC'),('History','История'),('Html','HTML-отчёт'),('NoSave','Сохранение отчётов'),('OutputDir','Папка отчётов'),('WatchIntervalSeconds','Интервал мониторинга'),('WatchRounds','Число циклов (0 = ∞)'),('PublicIP','Внешний IP'),('WANIPv4','WAN IPv4'),('Trace','DNS Trace'),('Route','Маршруты'),('RouteMode','Режим маршрута'),('HTTP','HTTP / TLS'),('PinnedHTTPS','HTTPS к каждому IP'),('HTTPURLs','URL проверок'),('ASN','ASN / оператор'),('SQLite','SQLite'),('NetworkProfile','Профиль сети'),('AgentName','Имя агента'),('Interface','Интерфейс'),('InterfaceFamily','Семейство интерфейса'),('NetworkTimeout','Тайм-аут сети, с'),('Telegram','Telegram'),('CollectorURL','Коллектор'),('results','Сводка и задержки'),('groups','Группы DNS-ответов'),('dns_rows','Таблица DNS'),('catalog','Каталог резолверов'),('save','Сохранить настройки'),('help','Справка'),('quit','Выход')]
SECTIONS = {'run':'ДЕЙСТВИЯ','Domain':'DNS И ПОДКЛЮЧЕНИЕ','NoPing':'ДИАГНОСТИКА И ОТЧЁТЫ','PublicIP':'РАСШИРЕННАЯ СЕТЬ','results':'РЕЗУЛЬТАТЫ И НАСТРОЙКИ'}
BOOLEANS = {'NoPing','Authoritative','Interception','Dnssec','History','Html','NoSave','PublicIP','Trace','Route','HTTP','PinnedHTTPS','ASN','SQLite','Telegram'}
RANGES = {'Workers':(1,32),'Count':(1,20),'TimeoutMs':(100,15000),'DnsTimeoutSeconds':(1,30),'DnsTries':(1,5),'ConnectTimeoutMs':(100,15000),'WatchIntervalSeconds':(5,86400),'WatchRounds':(0,100000),'NetworkTimeout':(1,30),'InterfaceFamily':(4,6)}


def update_value(cfg, key, value, engine):
    """Проверяет ввод до изменения рабочей конфигурации."""
    if key in RANGES:
        value=int(value); lo,hi=RANGES[key]
        if not lo<=value<=hi or (key=='InterfaceFamily' and value not in (4,6)): raise ValueError(f'Допустимый диапазон: {lo}–{hi}')
    elif key=='Domain':
        value=value.strip().rstrip('.').encode('idna').decode().lower()
        if len(value)>253 or not all(engine.re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?',s) for s in value.split('.')): raise ValueError('Некорректный домен')
    elif key in ('Server','ExpectedIPs'):
        value=list(dict.fromkeys(engine.ip(x) for x in engine.split(value)))
    elif key=='Ports':
        value=list(dict.fromkeys(int(x) for x in engine.split(value)))
        if len(value)>20 or any(not 1<=x<=65535 for x in value): raise ValueError('До 20 портов в диапазоне 1–65535')
    elif key=='WANIPv4':
        value=str(ipaddress.IPv4Address(value.strip())) if value.strip() else ''
    elif key=='HTTPURLs':
        from urllib.parse import urlsplit
        value=engine.split(value)
        if len(value)>8 or any(urlsplit(x).scheme not in ('http','https') or not urlsplit(x).hostname or urlsplit(x).username or urlsplit(x).password for x in value): raise ValueError('До восьми HTTP(S) URL без учётных данных')
    elif key in ('NetworkProfile','AgentName'):
        import observability
        if not observability.NAME.fullmatch(value): raise ValueError('Имя без пробелов, допустимы буквы, цифры, точка, дефис и подчёркивание')
    elif key=='OutputDir':
        value=value.strip()
        if not value: raise ValueError('Папка не может быть пустой')
    cfg[key]=value
    if key=='Transport': cfg['TcpOnly']=False
    if key=='Server' and value: cfg['Group']='Custom'
    if key=='WANIPv4' and value: cfg['PublicIP']=True


class JournalLexer(Lexer):
    """Выделяет статусы в журнале, не исполняя сетевой текст как разметку."""
    def lex_document(self,document):
        lines=document.lines
        def get_line(n):
            if n>=len(lines): return []
            line=lines[n]
            tokens=re.split(r'\b(OK|OPEN|GOOD|MATCH|SAME|WARN|PARTIAL|NXDOMAIN|NO_RECORDS|DIFFERENT|FAIL|ERROR|TIMEOUT|REFUSED|SERVFAIL|INCONCLUSIVE)\b',line)
            return [(('class:good' if t in ('OK','OPEN','GOOD','MATCH','SAME') else 'class:warn' if t in ('WARN','PARTIAL','NXDOMAIN','NO_RECORDS','DIFFERENT','INCONCLUSIVE') else 'class:bad') if i%2 else '',t) for i,t in enumerate(tokens)]
        return get_line


class Dashboard:
    def __init__(self,cfg,engine):
        self.cfg=dict(cfg); self.engine=engine; self.index=0; self.lines=[]; self.report={}; self.running=False; self.stop=threading.Event(); self.app=None; self.status='Готово к запуску'; self.round=0; self.done=0; self.total=0; self.positive=0; self.current_ips=set(); self.lock=threading.Lock(); self.view='log'; self.view_lines=[]; self.saved_cfg=dict(cfg); self.filter_text=''; self.sort_mode='latency'

    def append(self,text):
        with self.lock:
            self.lines.extend(str(text).rstrip().splitlines()); self.lines=self.lines[-2500:]
        if self.app: self.app.invalidate()

    def summary(self):
        s=self.report.get('Summary',{}); n=s.get('Queries',self.total); ok=s.get('Successful',self.positive)
        pct=self.done/max(1,self.total); filled=min(22,int(22*pct))
        def check(key,count):
            status=s.get(key)
            if status in (None,'SKIP'): return 'не проверялось' if s else '—'
            if status=='PARTIAL_COVERAGE': return 'частичная проверка'
            if status in ('INCONCLUSIVE','NO_BASELINE'): return 'недостаточно данных' if status=='INCONCLUSIVE' else 'нет базы'
            return str(s.get(count,0))
        groups=s.get('AnswerGroups','—'); divergent=s.get('DivergentRecordTypes','—')
        return [('class:title',f'  {s.get("Domain",self.cfg["Domain"])}  |  {s.get("Group",self.cfg["Group"])} / {s.get("Transport",self.cfg["Transport"])} / {s.get("RecordType",self.cfg["Type"])}\n'),('class:muted',f' {self.status}  •  цикл {self.round}\n'),('class:good',f' {"█"*filled}{"░"*(22-filled)}  {self.done}/{self.total}\n'),('class:good' if ok==n and n else 'class:warn',f' Ответов: {ok}/{n}   IP: {s.get("UniqueIPs",len(self.current_ips))}   ICMP: {s.get("ICMPReachable",0) if s.get("ICMPEnabled",not self.cfg["NoPing"]) else "откл."}\n'),('class:warn' if isinstance(divergent,int) and divergent else 'class:value',f' Групп ответов: {groups}   Типы с расхождениями: {divergent}\n'),('class:muted',f' Транспорты: {check("TransportComparisonStatus","TransportDifferences")}   Аномалии: {check("InterceptionStatus","InterceptionSignals")}\n'),('class:muted',f' История: {check("HistoryStatus","HistoryChanges")}   NS: {s.get("AuthorityStatus","—").replace("SKIP","не проверялось")}\n'),('class:muted',f' Время: {s.get("ElapsedSeconds",0)} с  •  Потоков: {s.get("Workers",self.cfg["Workers"])}\n')]

    def workspace_text(self):
        if self.view=='log': return self.log()
        return '\n'.join(self.view_lines)

    def switch_view(self, key):
        if key=='log': self.view='log'
        else: self.edit(key)
        if self.app: self.app.invalidate()

    def log(self):
        # Только данные, без интерпретации управляющих последовательностей от сети.
        with self.lock: lines=self.lines[-2500:]
        text='\n'.join(lines)
        return ''.join(c for c in text if c in '\n\t' or (ord(c)>=32 and ord(c)!=127 and not 128<=ord(c)<=159))

    def menu_text(self):
        out=[]
        for i,(key,title) in enumerate(MENU):
            if key in SECTIONS: out.append(('class:section',f' ─ {SECTIONS[key]} ─\n'))
            def click(event,i=i):
                if event.event_type==MouseEventType.MOUSE_UP:
                    self.index=i
                    if hasattr(self.app,'layout'): self.app.layout.focus(self.menu_control)
                    self.activate(); return None
                if event.event_type in (MouseEventType.SCROLL_UP,MouseEventType.SCROLL_DOWN):
                    self.index=max(0,min(len(MENU)-1,self.index+(-1 if event.event_type==MouseEventType.SCROLL_UP else 1))); return None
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
        if key in ('results','groups','catalog','help','dns_rows'):
            self.switch_view(key); return
        if key=='stop': self.stop.set(); self.status='Остановка после текущего цикла'; self.app.invalidate(); return
        if self.running:
            if key=='quit': self.status='Сначала F8 — остановка, затем F10 — выход'; self.app.invalidate()
            return
        if key in ('run','watch'):
            try:
                # Общая проверка параметров CLI перед запуском.
                with tempfile.TemporaryDirectory() as tmp:
                    path=self.engine.Path(tmp)/'settings.json'; path.write_text(json.dumps(self.cfg),encoding='utf-8')
                    errors=io.StringIO()
                    try:
                        with contextlib.redirect_stderr(errors): validated,selected,_=self.engine.parse_args(['--config',str(path),'--run'])
                    except SystemExit: raise ValueError(errors.getvalue().splitlines()[-1]) from None
                self.cfg=validated
                if not selected: raise ValueError('Нет выбранных DNS')
            except ValueError as exc: self.append(str(exc)); return
            self.running=True; self.stop.clear(); self.report={}; self.lines=[]; self.view='log'; self.status='Проверка выполняется'; self.round=0
            threading.Thread(target=self.worker,args=(key=='watch',selected),daemon=True).start(); return
        if key in BOOLEANS:
            self.cfg[key]=not self.cfg[key]; self.app.invalidate(); return
        self.app.exit(result=key)

    def worker(self,watch,selected):
        previous=[]; cfg={**self.cfg,'Watch':watch,'Color':False}
        try:
            while not self.stop.is_set():
                self.round+=1; self.done=0; self.positive=0; self.current_ips=set(); self.report={}; self.total=len(list(self.engine.jobs_for(cfg,selected))); self.status='DNS-запросы'; self.app.invalidate()
                def on_query(i,n,q):
                    self.done=i; self.total=n; self.positive+=q['Status']=='OK'; self.current_ips.update(q['Records']); self.app.invalidate()
                def on_report(report):
                    self.report=report
                    if self.view in ('results','groups','dns_rows'): self.edit(self.view)
                    self.app.invalidate()
                code,previous=self.engine.scan(cfg,selected,previous,emit=self.append,on_query=on_query,on_report=on_report)
                self.status=f'Цикл {self.round}: код {code}'
                if code in (2,3,4) or not watch or (cfg['WatchRounds'] and self.round>=cfg['WatchRounds']): break
                self.status=f'Следующая проверка через {cfg["WatchIntervalSeconds"]} с'; self.app.invalidate()
                self.stop.wait(cfg['WatchIntervalSeconds'])
        except Exception as exc: self.append(f'Ошибка: {exc}'); self.status='Ошибка диагностики'
        finally:
            self.running=False
            if self.stop.is_set(): self.status='Мониторинг остановлен'
            self.app.invalidate()

    def build(self, input=None, output=None):
        menu=FormattedTextControl(self.menu_text,focusable=True,show_cursor=False,get_cursor_position=lambda:Point(x=0,y=self.index+sum(key in SECTIONS for key,_ in MENU[:self.index+1]))); self.menu_control=menu
        menu_window=Window(menu,wrap_lines=False,always_hide_cursor=True)
        def stats_text():
            def focus_stats(event):
                if event.event_type==MouseEventType.MOUSE_UP: self.app.layout.focus(stats); return None
                return NotImplemented
            return [(style,text,focus_stats) for style,text in self.summary()]
        stats=FormattedTextControl(stats_text,focusable=True,show_cursor=False)
        journal=TextArea(text=self.workspace_text(),read_only=True,scrollbar=True,wrap_lines=False,focusable=True,lexer=JournalLexer())
        current_view=[self.view]
        def refresh(app):
            text=self.workspace_text()
            if journal.text!=text or current_view[0]!=self.view:
                changed=current_view[0]!=self.view; current_view[0]=self.view
                at_end=journal.buffer.cursor_position==len(journal.text) or not journal.text
                pos=0 if changed else len(text) if at_end and self.view=='log' else min(journal.buffer.cursor_position,len(text))
                journal.buffer.set_document(Document(text,pos),bypass_readonly=True)
        kb=KeyBindings(); focused=Condition(lambda:self.app.layout.has_focus(menu))
        @kb.add('up',filter=focused)
        def up(event): self.index=(self.index-1)%len(MENU)
        @kb.add('down',filter=focused)
        def down(event): self.index=(self.index+1)%len(MENU)
        for number,key in enumerate(SECTIONS,1):
            def jump(event,key=key):
                self.index=next(i for i,(k,_) in enumerate(MENU) if k==key); event.app.layout.focus(menu)
            kb.add('escape',str(number))(jump)
        @kb.add('home',filter=focused)
        def home(event): self.index=0
        @kb.add('end',filter=focused)
        def end(event): self.index=len(MENU)-1
        @kb.add('pageup',filter=focused)
        def pgup(event): self.index=max(0,self.index-10)
        @kb.add('pagedown',filter=focused)
        def pgdown(event): self.index=min(len(MENU)-1,self.index+10)
        @kb.add('enter',filter=focused)
        def enter(event): self.activate()
        @kb.add(' ',filter=focused)
        def space(event):
            if MENU[self.index][0] in BOOLEANS: self.activate()
        @kb.add('tab')
        def tab(event): event.app.layout.focus_next()
        @kb.add('s-tab')
        def back(event): event.app.layout.focus_previous()
        @kb.add('f5')
        def start(event): self.index=0; self.activate()
        @kb.add('f6')
        def watch(event): self.index=1; self.activate()
        @kb.add('f8')
        def stop(event): self.stop.set(); self.status='Остановка после текущего цикла' if self.running else 'Нет активной проверки'
        @kb.add('f2')
        def save(event): self.index=next(i for i,(k,_) in enumerate(MENU) if k=='save'); self.activate()
        @kb.add('f3')
        def result(event): self.switch_view('results'); event.app.layout.focus(journal)
        @kb.add('f4')
        def logs(event): self.switch_view('log'); event.app.layout.focus(journal)
        @kb.add('f7')
        def groups(event): self.switch_view('groups'); event.app.layout.focus(journal)
        @kb.add('f9')
        def dns_rows(event): self.switch_view('dns_rows'); event.app.layout.focus(journal)
        @kb.add('c-f')
        def filter_rows(event):
            if not self.running: event.app.exit(result='filter_rows')
        @kb.add('c-s')
        def sort_rows(event):
            self.sort_mode={'latency':'provider','provider':'status','status':'latency'}[self.sort_mode]; self.switch_view('dns_rows')
        @kb.add('f1')
        def help_key(event): self.switch_view('help'); event.app.layout.focus(journal)
        @kb.add('f10')
        @kb.add('escape')
        @kb.add('c-c')
        def quit(event):
            if self.running: self.stop.set(); self.status='Остановка после текущего цикла; повторите выход после завершения'
            else: event.app.exit(result='quit')
        def frame(body, title, control, **kwargs):
            f=Frame(body,title=lambda:[('class:value',('● ' if self.app and self.app.layout.has_focus(control) else '○ ')+title)],**kwargs)
            f.container.style=lambda:'class:frame class:focus' if self.app and self.app.layout.has_focus(control) else 'class:frame'
            return f
        def tabs():
            result=[]
            for key,title in [('log','F4 Журнал'),('results','F3 Сводка'),('groups','F7 Группы'),('dns_rows','F9 DNS'),('catalog','Каталог'),('help','F1 Справка')]:
                def click(event,key=key):
                    if event.event_type==MouseEventType.MOUSE_UP:
                        self.switch_view(key); self.app.layout.focus(journal); return None
                    return NotImplemented
                result.append(('class:active' if self.view==key else 'class:value',' '+title+' ',click))
            return result
        def context():
            key,title=MENU[self.index]; value=self.cfg.get(key,'')
            if key in BOOLEANS: value='ВКЛ' if (not value if key in ('NoPing','NoSave') else value) else 'ВЫКЛ'
            if isinstance(value,list): value=', '.join(map(str,value))
            return [('class:value',' '+title+(' · '+str(value) if value!='' else '')+'\n'),('class:muted',' '+ui_help.hint(key))]
        root=HSplit([Window(FormattedTextControl(f' DNS CHECKER {self.engine.VERSION}  •  ЦЕНТР СЕТЕВОЙ ДИАГНОСТИКИ ',style='class:title'),height=1),VSplit([frame(menu_window,'Управление',menu,width=Dimension(min=29,preferred=43,max=56)),HSplit([frame(Window(stats,height=8,wrap_lines=True),'Статистика',stats),Window(FormattedTextControl(tabs),height=1),frame(journal,'Рабочая область',journal),Frame(Window(FormattedTextControl(context),height=4,wrap_lines=True),title='Подсказка')])]),Window(FormattedTextControl(' ↑↓/PgUp/PgDn выбор · Tab/Shift+Tab окна · Alt+1…5 разделы · F5 запуск · F6 мониторинг\n F1 помощь · F2 сохранить · F8 стоп · F10 выход · Ctrl+F фильтр · Ctrl+S сортировка ',style='class:muted'),height=2)])
        self.app=Application(layout=Layout(root,focused_element=menu),key_bindings=kb,style=STYLE,full_screen=True,mouse_support=True,before_render=refresh,refresh_interval=.25,input=input,output=output)
        return self.app

    def edit(self,key):
        cfg=self.cfg; e=self.engine
        if key=='filter_rows':
            value=self.run_dialog(input_dialog(title='Фильтр DNS',text='Имя DNS, IP, статус или транспорт. Пример: TIMEOUT, Google, 8.47.69.0. Пусто — все.',default=self.filter_text,ok_text='Применить',cancel_text='Отмена',style=STYLE))
            if value is not None: self.filter_text=value; self.switch_view('dns_rows')
            return True
        if key=='quit':
            dirty=self.cfg!=self.saved_cfg
            return not self.run_dialog(yes_no_dialog(title='Выход из DNS Checker',text='Выйти?'+(' Несохранённые настройки будут потеряны.' if dirty else ''),yes_text='Выйти',no_text='Остаться',style=STYLE),safe_exit=True)
        if key=='save':
            path=e.ROOT/'config.local.json'; old=json.loads(path.read_text(encoding='utf-8-sig')) if path.exists() else {}
            keys={k for k,_ in MENU if k in cfg}; keys.add('TcpOnly'); old.update({k:cfg[k] for k in keys}); tmp=path.with_suffix('.json.tmp'); tmp.write_text(json.dumps(old,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); tmp.replace(path); self.status='Личные настройки сохранены'; self.saved_cfg=dict(cfg); return True
        if key=='dns_rows':
            self.view='dns_rows'; rows=self.report.get('Queries',[])
            filtered=[q for q in rows if self.filter_text.casefold() in str(q).casefold()]
            if self.sort_mode=='latency': filtered.sort(key=lambda q:(q['Status']!='OK',q['DNS_ms']))
            elif self.sort_mode=='provider': filtered.sort(key=lambda q:q['Provider'].casefold())
            else: filtered.sort(key=lambda q:(q['Status'],q['Provider']))
            self.view_lines=[f'ТАБЛИЦА DNS · {len(filtered)}/{len(rows)} · фильтр: {self.filter_text or "все"} · сортировка: {self.sort_mode}', 'Ctrl+F — фильтр; Ctrl+S — сменить сортировку; F4 — журнал.',e.table(filtered,('Provider','DNS','Type','ActualTransport','Status','DNS_ms','Records','Error'))]; return True
        if key=='groups':
            self.view='groups'; data=self.report.get('AnswerAgreement',{}); self.view_lines=['ГРУППЫ ОПРЕДЕЛЁННЫХ DNS-ОТВЕТОВ','Доля среди определённых ответов каждого типа; большинство не является доказательством правильности.','']
            if not data: self.view_lines.append('Сначала завершите диагностику.')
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
            self.view='catalog'; self.view_lines=e.table(e.select_resolvers(cfg),('Group','Name','DNS','DoH','DoT')).splitlines(); return True
        if key=='help':
            self.view='help'; self.view_lines=['F1 справка · F3 сводка · F4 журнал · F7 группы · F9 DNS · Ctrl+F фильтр · Ctrl+S сортировка · F6 мониторинг · F8 стоп · F10 выход.','Стрелки — выбор пункта; Enter — действие; Tab / Shift+Tab — переход между окнами; Alt+1…5 — разделы меню.','Мышь — выбор меню, прокрутка журнала; F5 — запуск; F2 — сохранение.','Esc во время мониторинга — остановка после текущей проверки.','Коды DNS (OK, NXDOMAIN и др.) сохраняются в отчётах для совместимости.','Различия DNS не доказывают перехват. Отсутствие ping не означает недоступность сервиса.','Справка по CLI: --help; инструкции: docs/ru/.']; return True
        choices={'Group':e.GROUPS,'Type':e.TYPES,'Transport':e.TRANSPORTS,'RouteMode':('Traceroute','MTR'),'preset':('Быстрая','Полная','DDNS')}
        title=dict(MENU).get(key,key)
        if key in choices:
            v=self.run_dialog(radiolist_dialog(title=title,text=ui_help.hint(key),values=[(x,x) for x in choices[key]],default=cfg.get(key),ok_text='Выбрать',cancel_text='Отмена',style=STYLE))
            if v is None:return True
            if key=='preset':
                cfg.update(Transport='All' if v=='Полная' else 'Auto',TcpOnly=False,Authoritative=v!='Быстрая',Interception=v=='Полная',NoPing=v=='Быстрая')
                if v=='DDNS': cfg['History']=True
            else:update_value(cfg,key,v,e)
        else:
            current=cfg[key]; current=','.join(map(str,current)) if isinstance(current,list) else str(current)
            v=self.run_dialog(input_dialog(title=title,text=ui_help.hint(key),default=current,validator=Validator.from_callable(lambda v: self.valid_value(key,v),error_message='Некорректное значение — см. пояснение выше',move_cursor_to_end=True),ok_text='Применить',cancel_text='Отмена',style=STYLE))
            if v is not None:update_value(cfg,key,v,e)
        return True

    def run_dialog(self, dialog, safe_exit=False):
        # Esc всегда отменяет диалог; подтверждение выхода начинается с безопасной кнопки.
        keys=KeyBindings()
        @keys.add('escape',eager=True)
        def cancel(event): event.app.exit(result=False if safe_exit else None)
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
            try:
                if not self.edit(action):return 0
            except (ValueError,OSError,UnicodeError) as exc:
                message_dialog(title='Ошибка',text=str(exc),ok_text='Закрыть',style=STYLE).run()
