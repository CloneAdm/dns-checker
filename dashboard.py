"""Полноэкранная консоль: настройки, диагностика, журнал и статистика."""
import json
import threading
from prompt_toolkit import Application
from prompt_toolkit.filters import Condition
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import Layout, HSplit, VSplit, Window, FormattedTextControl
from prompt_toolkit.layout.dimension import Dimension
from prompt_toolkit.mouse_events import MouseEventType
from prompt_toolkit.shortcuts import input_dialog, radiolist_dialog, message_dialog
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import Frame, TextArea
from prompt_toolkit.document import Document
from prompt_toolkit.data_structures import Point
from prompt_toolkit.lexers import Lexer
import re

STYLE = Style.from_dict({'': 'bg:#101923 #e4edf5', 'frame.border':'#46788e', 'frame.label':'#73d9e9 bold', 'title':'bg:#15364b #b3f4ff bold', 'active':'bg:#28647d #ffffff bold', 'item':'#b8d3e0', 'good':'#80e3a2 bold', 'warn':'#ffd078 bold', 'bad':'#ff9696 bold', 'muted':'#91a7b7', 'dialog':'bg:#15364b #e4edf5', 'button.focused':'bg:#28647d #ffffff bold'})
MENU = [('run','Запустить диагностику'),('watch','Мониторинг DDNS'),('stop','Остановить мониторинг'),('preset','Сценарий проверки'),('Domain','Домен'),('Group','Группа DNS'),('Type','Тип записей'),('Transport','Транспорт DNS'),('Server','Свои DNS'),('Ports','TCP-порты'),('ExpectedIPs','Ожидаемые IP'),('Workers','Потоки'),('Count','Количество ping'),('TimeoutMs','Тайм-аут ping, мс'),('DnsTimeoutSeconds','Тайм-аут DNS, с'),('DnsTries','Попытки DNS'),('ConnectTimeoutMs','Тайм-аут TCP, мс'),('NoPing','ICMP'),('Authoritative','Авторитетные NS'),('Interception','Аномалии DNS'),('Dnssec','DNSSEC'),('History','История'),('Html','HTML-отчёт'),('NoSave','Сохранение отчётов'),('OutputDir','Папка отчётов'),('WatchIntervalSeconds','Интервал мониторинга'),('WatchRounds','Число циклов (0 = ∞)'),('results','Сводка и задержки'),('catalog','Каталог резолверов'),('save','Сохранить настройки'),('help','Справка'),('quit','Выход')]
BOOLEANS = {'NoPing','Authoritative','Interception','Dnssec','History','Html','NoSave'}
RANGES = {'Workers':(1,32),'Count':(1,20),'TimeoutMs':(100,15000),'DnsTimeoutSeconds':(1,30),'DnsTries':(1,5),'ConnectTimeoutMs':(100,15000),'WatchIntervalSeconds':(5,86400),'WatchRounds':(0,100000)}


def update_value(cfg, key, value, engine):
    """Проверяет ввод до изменения рабочей конфигурации."""
    if key in RANGES:
        value=int(value); lo,hi=RANGES[key]
        if not lo<=value<=hi: raise ValueError(f'Допустимый диапазон: {lo}–{hi}')
    elif key=='Domain':
        value=value.strip().rstrip('.').encode('idna').decode().lower()
        if len(value)>253 or not all(engine.re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?',s) for s in value.split('.')): raise ValueError('Некорректный домен')
    elif key in ('Server','ExpectedIPs'):
        value=list(dict.fromkeys(engine.ip(x) for x in engine.split(value)))
    elif key=='Ports':
        value=list(dict.fromkeys(int(x) for x in engine.split(value)))
        if len(value)>20 or any(not 1<=x<=65535 for x in value): raise ValueError('До 20 портов в диапазоне 1–65535')
    elif key=='OutputDir':
        value=value.strip()
        if not value: raise ValueError('Папка не может быть пустой')
    cfg[key]=value
    if key=='Transport': cfg['TcpOnly']=False
    if key=='Server' and value: cfg['Group']='Custom'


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
        self.cfg=dict(cfg); self.engine=engine; self.index=0; self.lines=[]; self.report={}; self.running=False; self.stop=threading.Event(); self.app=None; self.status='Готово к запуску'; self.round=0; self.done=0; self.total=0; self.positive=0; self.current_ips=set(); self.lock=threading.Lock()

    def append(self,text):
        with self.lock:
            self.lines.extend(str(text).rstrip().splitlines()); self.lines=self.lines[-2500:]
        if self.app: self.app.invalidate()

    def summary(self):
        s=self.report.get('Summary',{}); n=s.get('Queries',self.total); ok=s.get('Successful',self.positive)
        pct=self.done/max(1,self.total); filled=min(22,int(22*pct))
        return [('class:title',f'  {self.cfg["Domain"]}  |  {self.cfg["Group"]} / {self.cfg["Transport"]} / {self.cfg["Type"]}\n'),('class:muted',f' {self.status}  •  цикл {self.round}\n'),('class:good',f' {"█"*filled}{"░"*(22-filled)}  {self.done}/{self.total}\n'),('class:good',f' Ответов: {ok}/{n}   IP: {s.get("UniqueIPs",len(self.current_ips))}   ICMP: {s.get("ICMPReachable",0)}\n'),('class:warn',f' Расхождения: {s.get("TransportDifferences",0)}   Изменения: {s.get("HistoryChanges",0)}   Аномалии: {s.get("InterceptionSignals",0)}\n'),('class:muted',f' Время: {s.get("ElapsedSeconds",0)} с  •  Потоков: {self.cfg["Workers"]}\n')]

    def log(self):
        # Только данные, без интерпретации управляющих последовательностей от сети.
        with self.lock: lines=self.lines[-2500:]
        text='\n'.join(lines)
        return ''.join(c for c in text if c in '\n\t' or (ord(c)>=32 and ord(c)!=127 and not 128<=ord(c)<=159))

    def menu_text(self):
        out=[]
        for i,(key,title) in enumerate(MENU):
            def click(event,i=i):
                if event.event_type==MouseEventType.MOUSE_UP:
                    self.index=i; self.activate(); return None
                return NotImplemented
            val=self.cfg.get(key)
            if key in BOOLEANS: val='ВКЛ' if (not val if key in ('NoPing','NoSave') else val) else 'ВЫКЛ'
            if isinstance(val,list): val=','.join(map(str,val)) or '—'
            if key=='Domain': val=None
            label=f' {"›" if i==self.index else " "} {title}' + (f' · {val}' if val is not None else '')
            out.append(('class:active' if i==self.index else 'class:item',label+'\n',click))
        return out

    def activate(self):
        key=MENU[self.index][0]
        if key=='stop': self.stop.set(); self.status='Остановка после текущего цикла'; self.app.invalidate(); return
        if self.running:
            if key=='quit': self.stop.set(); self.status='Дождитесь конца текущей проверки'; self.app.invalidate()
            return
        if key in ('run','watch'):
            try:
                selected=self.engine.select_resolvers(self.cfg)
                if not selected: raise ValueError('Нет выбранных DNS')
            except ValueError as exc: self.append(str(exc)); return
            self.running=True; self.stop.clear(); self.report={}; self.lines=[]; self.status='Проверка выполняется'; self.round=0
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
                def on_report(report): self.report=report; self.app.invalidate()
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
        menu=FormattedTextControl(self.menu_text,focusable=True,show_cursor=False,get_cursor_position=lambda:Point(x=0,y=self.index))
        menu_window=Window(menu,wrap_lines=False,always_hide_cursor=True)
        journal=TextArea(text=self.log(),read_only=True,scrollbar=True,wrap_lines=False,focusable=True,lexer=JournalLexer())
        def refresh(app):
            text=self.log()
            if journal.text!=text:
                at_end=journal.buffer.cursor_position==len(journal.text) or not journal.text
                pos=len(text) if at_end else min(journal.buffer.cursor_position,len(text))
                journal.buffer.set_document(Document(text,pos),bypass_readonly=True)
        kb=KeyBindings(); focused=Condition(lambda:self.app.layout.has_focus(menu))
        @kb.add('up',filter=focused)
        def up(event): self.index=(self.index-1)%len(MENU)
        @kb.add('down',filter=focused)
        def down(event): self.index=(self.index+1)%len(MENU)
        @kb.add('enter',filter=focused)
        def enter(event): self.activate()
        @kb.add('tab')
        def tab(event): event.app.layout.focus_next()
        @kb.add('s-tab')
        def back(event): event.app.layout.focus_previous()
        @kb.add('f5')
        def start(event): self.index=0; self.activate()
        @kb.add('f2')
        def save(event): self.index=next(i for i,(k,_) in enumerate(MENU) if k=='save'); self.activate()
        @kb.add('escape')
        @kb.add('c-c')
        def quit(event):
            if self.running: self.stop.set(); self.status='Остановка после текущего цикла'
            else: event.app.exit(result='quit')
        root=HSplit([Window(FormattedTextControl(' DNS CHECKER 5.0  •  ЦЕНТР СЕТЕВОЙ ДИАГНОСТИКИ ',style='class:title'),height=1),VSplit([Frame(menu_window,title='Управление',width=Dimension(min=29,preferred=39,max=48)),HSplit([Frame(Window(FormattedTextControl(self.summary),height=6,wrap_lines=True),title='Статистика'),Frame(journal,title='Журнал / результаты')])]),Window(FormattedTextControl(' ↑↓ выбор  Enter действие  Tab фокус  F5 запуск  F2 сохранить  Esc остановить/выход ',style='class:muted'),height=1)])
        self.app=Application(layout=Layout(root,focused_element=menu),key_bindings=kb,style=STYLE,full_screen=True,mouse_support=True,before_render=refresh,refresh_interval=.25,input=input,output=output)
        return self.app

    def edit(self,key):
        cfg=self.cfg; e=self.engine
        if key=='quit': return False
        if key=='save':
            path=e.ROOT/'config.local.json'; old=json.loads(path.read_text(encoding='utf-8-sig')) if path.exists() else {}
            keys={k for k,_ in MENU if k in cfg}; keys.add('TcpOnly'); old.update({k:cfg[k] for k in keys}); tmp=path.with_suffix('.json.tmp'); tmp.write_text(json.dumps(old,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); tmp.replace(path); self.status='Личные настройки сохранены'; return True
        if key=='results':
            if not self.report: self.lines=['Сначала запустите диагностику.']; return True
            s=self.report['Summary']; total=max(1,s['Queries']); lines=['РАСПРЕДЕЛЕНИЕ ОТВЕТОВ']
            for state,n in sorted(s['StatusCounts'].items()): lines.append(f'{state:16} {"█"*round(n/total*30)} {n}')
            lines+=['','БЫСТРЫЕ DNS (мс)']; ranks=self.report.get('Ranking',[]); mx=max([1]+[r['DNS_ms'] for r in ranks])
            for r in ranks: lines.append(f'{r["Provider"]} / {r["Transport"]}: {r["DNS_ms"]} мс '+ '█'*max(1,round(r['DNS_ms']/mx*24)))
            lines+=['','УНИКАЛЬНЫЕ IP',e.table(self.report.get('UniqueIPs',[]),('IP','Resolvers','Ping','RTT_ms','Loss_pct')),'','ОЦЕНКА']
            lines += [f'{r["Level"]}: {r["Finding"]} {r["Action"]}' for r in self.report.get('Assessment',[])]
            self.lines=lines; return True
        if key=='catalog':
            self.lines=e.table(e.select_resolvers(cfg),('Group','Name','DNS','DoH','DoT')).splitlines(); return True
        if key=='help':
            self.lines=['Стрелки — выбор пункта; Enter — действие; Tab / Shift+Tab — переход к журналу.','Мышь — выбор меню, прокрутка журнала; F5 — запуск; F2 — сохранение.','Esc во время мониторинга — остановка после текущей проверки.','Коды DNS (OK, NXDOMAIN и др.) сохраняются в отчётах для совместимости.','Различия DNS не доказывают перехват. Отсутствие ping не означает недоступность сервиса.','Справка по CLI: --help; инструкции: docs/ru/.']; return True
        choices={'Group':e.GROUPS,'Type':e.TYPES,'Transport':e.TRANSPORTS,'preset':('Быстрая','Полная','DDNS')}
        title=dict(MENU).get(key,key)
        if key in choices:
            v=radiolist_dialog(title=title,text='Выберите вариант стрелками, пробелом и Enter',values=[(x,x) for x in choices[key]],default=cfg.get(key),ok_text='Выбрать',cancel_text='Отмена',style=STYLE).run()
            if v is None:return True
            if key=='preset':
                cfg.update(Transport='All' if v=='Полная' else 'Auto',TcpOnly=False,Authoritative=v!='Быстрая',Interception=v=='Полная',NoPing=v=='Быстрая')
                if v=='DDNS': cfg['History']=True
            else:update_value(cfg,key,v,e)
        else:
            current=cfg[key]; current=','.join(map(str,current)) if isinstance(current,list) else str(current)
            v=input_dialog(title=title,text='Введите значение (списки через запятую)',default=current,ok_text='Применить',cancel_text='Отмена',style=STYLE).run()
            if v is not None:update_value(cfg,key,v,e)
        return True

    def run(self):
        while True:
            action=self.build().run()
            try:
                if not self.edit(action):return 0
            except (ValueError,OSError,UnicodeError) as exc:
                message_dialog(title='Ошибка',text=str(exc),ok_text='Закрыть',style=STYLE).run()
