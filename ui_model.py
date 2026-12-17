"""Палитра, модель меню, проверка параметров и подсветка журнала."""
import ipaddress
import re
from prompt_toolkit.styles import Style
from prompt_toolkit.lexers import Lexer

STYLE = Style.from_dict({'': 'bg:#101923 #e4edf5', 'frame.border':'#46788e', 'frame.label':'#73d9e9 bold', 'title':'bg:#15364b #b3f4ff bold', 'active':'bg:#28647d #ffffff bold', 'item':'#b8d3e0', 'good':'#80e3a2 bold', 'warn':'#ffd078 bold', 'bad':'#ff9696 bold', 'muted':'#91a7b7', 'dialog':'bg:#15364b #e4edf5', 'button.focused':'bg:#28647d #ffffff bold', 'focus frame.border':'#56e2ed bold', 'focus frame.label':'#b3f4ff bold', 'selected':'bg:#20445a #e4edf5', 'section':'bg:#172c3e #72c4d4 bold', 'value':'#75d9ff bold', 'off':'#ffb59e', 'cursor-line':'bg:#20445a', 'button':'bg:#253d50 #d8e9f3', 'dialog.body':'bg:#15364b #e4edf5', 'dialog shadow':'bg:#0b1119'})
MENU = [('run','Запустить диагностику'),('watch','Мониторинг DDNS'),('stop','Остановить мониторинг'),('preset','Сценарий проверки'),('Domain','Домен'),('Group','Группа DNS'),('Type','Тип записей'),('Transport','Транспорт DNS'),('Server','Свои DNS'),('Ports','TCP-порты'),('ExpectedIPs','Ожидаемые IP'),('Workers','Потоки'),('Count','Количество ping'),('TimeoutMs','Тайм-аут ping, мс'),('DnsTimeoutSeconds','Тайм-аут DNS, с'),('DnsTries','Попытки DNS'),('ConnectTimeoutMs','Тайм-аут TCP, мс'),('NoPing','ICMP'),('Authoritative','Авторитетные NS'),('Interception','Аномалии DNS'),('Dnssec','DNSSEC'),('History','История'),('Html','HTML-отчёт'),('NoSave','Сохранение отчётов'),('OutputDir','Папка отчётов'),('WatchIntervalSeconds','Интервал мониторинга'),('WatchRounds','Число циклов (0 = ∞)'),('PublicIP','Внешний IP'),('WANIPv4','WAN IPv4'),('Trace','DNS Trace'),('Route','Маршруты'),('RouteMode','Режим маршрута'),('HTTP','HTTP / TLS'),('PinnedHTTPS','HTTPS к каждому IP'),('HTTPURLs','URL проверок'),('ASN','ASN / оператор'),('SQLite','SQLite'),('NetworkProfile','Профиль сети'),('AgentName','Имя агента'),('Interface','Интерфейс'),('InterfaceFamily','Семейство интерфейса'),('NetworkTimeout','Тайм-аут сети, с'),('Telegram','Telegram'),('Webhook','HTTPS Webhook'),('CollectorURL','Коллектор'),('results','Сводка и задержки'),('groups','Группы DNS-ответов'),('dns_rows','Таблица DNS'),('catalog','Каталог резолверов'),('catalog_edit','Редактор каталога DNS'),('catalog_audit','Аудит каталога DNS'),('wizard','Мастер диагностики'),('system_dns_test','Аудит системных DNS'),('dns64_test','DNS64 / NAT64'),('records_test','Расширенные DNS-записи'),('mtu_test','Проверка MTU IPv4'),('loopback_test','Проверка NAT Loopback'),('outbox_test','Очередь доставки агентов'),('next_tools','Дополнительная лаборатория'),('schedule_ui','Расписание мониторинга'),('local_network','Параметры локальной сети'),('task_status','Состояние фоновых задач'),('ops_center','Центр эксплуатации'),('lab_result','Последний результат лаборатории'),('theme','Цветовая тема'),('favorites','Избранные домены'),('favorite_add','Добавить / убрать домен в избранном'),('recent','Недавние домены'),('find_setting','Поиск параметра'),('profile_save','Сохранить профиль'),('profile_load','Загрузить профиль'),('history_db','История SQLite'),('incidents','События DNS'),('compare_db','Сравнить отчёты'),('save','Сохранить настройки'),('help','Справка'),('quit','Выход')]
SECTIONS = {'run':'ДЕЙСТВИЯ','Domain':'DNS И ПОДКЛЮЧЕНИЕ','NoPing':'ДИАГНОСТИКА И ОТЧЁТЫ','PublicIP':'РАСШИРЕННАЯ СЕТЬ','results':'РЕЗУЛЬТАТЫ И НАСТРОЙКИ'}
BOOLEANS = {'NoPing','Authoritative','Interception','Dnssec','History','Html','NoSave','PublicIP','Trace','Route','HTTP','PinnedHTTPS','ASN','SQLite','Telegram','Webhook'}
RANGES = {'Workers':(1,32),'Count':(1,20),'TimeoutMs':(100,15000),'DnsTimeoutSeconds':(1,30),'DnsTries':(1,5),'ConnectTimeoutMs':(100,15000),'WatchIntervalSeconds':(5,86400),'WatchRounds':(0,100000),'NetworkTimeout':(1,30),'InterfaceFamily':(4,6)}


def update_value(cfg, key, value, engine):
    """Проверяет ввод до изменения рабочей конфигурации."""
    choices={'Group':engine.GROUPS,'Type':engine.TYPES,'Transport':engine.TRANSPORTS,'RouteMode':('Traceroute','MTR')}
    if key in choices:
        if value not in choices[key]:raise ValueError('Недопустимое значение: '+key)
    elif key in RANGES:
        if type(value) is not int and (not isinstance(value,str) or not re.fullmatch(r'[0-9]+',value.strip())):
            raise ValueError('Требуется целое число')
        value=int(value);lo,hi=RANGES[key]
        if not lo<=value<=hi or (key=='InterfaceFamily' and value not in (4,6)): raise ValueError(f'Допустимый диапазон: {lo}–{hi}')
    elif key=='Domain':
        value=value.strip().rstrip('.').encode('idna').decode().lower()
        if len(value)>253 or not all(engine.re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?',s) for s in value.split('.')): raise ValueError('Некорректный домен')
    elif key in ('Server','ExpectedIPs','ExpectedSystemDNS'):
        value=list(dict.fromkeys(engine.ip(x) for x in engine.split(value)))
    elif key=='Ports':
        value=list(dict.fromkeys(int(x) for x in engine.split(value)))
        if len(value)>20 or any(not 1<=x<=65535 for x in value): raise ValueError('До 20 портов в диапазоне 1–65535')
    elif key=='WANIPv4':
        value=str(ipaddress.IPv4Address(value.strip())) if value.strip() else ''
    elif key=='HTTPURLs':
        from suite import validate_http_url
        value=engine.split(value)
        if len(value)>8:raise ValueError('До восьми HTTP(S) URL без учётных данных')
        for url in value:validate_http_url(url)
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
            tokens=re.split(r'\b(OK|OPEN|GOOD|MATCH|SAME|WARN|PARTIAL|NXDOMAIN|NO_RECORDS|DIFFERENT|FAIL|ERROR|TIMEOUT|REFUSED|SERVFAIL|INCONCLUSIVE|RUNNING|FINISHED|STOPPING|CANCELLED|STALE|FRESH|DELIVERED|PENDING|UNKNOWN|ACK|CLOSED)\b',line)
            return [(('class:good' if t in ('OK','OPEN','GOOD','MATCH','SAME','FINISHED','FRESH','DELIVERED','CLOSED') else 'class:warn' if t in ('WARN','PARTIAL','NXDOMAIN','NO_RECORDS','DIFFERENT','INCONCLUSIVE','STOPPING','CANCELLED','STALE','PENDING','UNKNOWN','ACK','RUNNING') else 'class:bad') if i%2 else '',t) for i,t in enumerate(tokens)]
        return get_line

