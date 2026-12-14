"""Диалоги лаборатории диагностики для основного оконного интерфейса."""
import copy
import json
import threading
from prompt_toolkit.shortcuts import input_dialog, radiolist_dialog, yes_no_dialog, message_dialog
from prompt_toolkit.validation import Validator
import diagnostics_lab as lab
import network_lab as netlab
import ui_tools
import observability

ACTIONS={'wizard','catalog_edit','theme','benchmark','latency_history','dns64_test','system_dns_test','records_test','mtu_test','loopback_test','outbox_test'}


def action(ui,key):
    cfg=ui.cfg; e=ui.engine; style=ui.style
    def choose(title,text,values,default=None):
        return ui.run_dialog(radiolist_dialog(title=title,text=text,values=values,default=default,ok_text='Выбрать',cancel_text='Отмена',style=style))
    def ask(title,text,default='',validator=None):
        return ui.run_dialog(input_dialog(title=title,text=text,default=str(default),validator=Validator.from_callable(validator,error_message='Проверьте значение') if validator else None,ok_text='Применить',cancel_text='Отмена',style=style))
    def yes(title,text):
        return ui.run_dialog(yes_no_dialog(title=title,text=text,yes_text='Да',no_text='Остаться',style=style),safe_exit=True)
    def launch(title,fn):
        ui.start_lab(title,lambda:netlab.result_lines(title,fn(),e));return True
    if key=='records_test':
        name=ask('Расширенные записи','Имя DNS, например example.com, _dmarc.example.com; для PTR — IPv4 или IPv6.',cfg['Domain'])
        if name is None:return True
        kinds=ask('Типы записей','Через запятую: '+', '.join(netlab.RECORD_TYPES)+'. Для IP используйте только PTR.','MX,TXT,NS,SOA,HTTPS')
        if kinds is None:return True
        kinds=netlab.record_types(kinds);netlab.record_name(name,kinds)
        resolver=ask('Резолвер','SYSTEM — системный DNS; либо IP, например 1.1.1.1. DoH/DoT требуют endpoint в каталоге.',cfg.get('LabResolver','SYSTEM'))
        if resolver is None:return True
        resolver=resolver.strip(); resolver=resolver if resolver=='SYSTEM' else e.ip(resolver)
        transport=choose('Транспорт DNS','Выберите один транспорт. F8 останавливает между запросами.',[(t,t) for t in ('Auto','UDP','TCP','DoH','DoT')],cfg.get('LabTransport','Auto'))
        if transport is None:return True
        snapshot=copy.deepcopy(cfg)
        return launch('РАСШИРЕННЫЕ DNS-ЗАПИСИ',lambda:netlab.records(snapshot,e,name,kinds,resolver,transport,ui.stop))
    if key=='mtu_test':
        target=ask('Проверка IPv4 MTU','Введите IP доступного вам узла, отвечающего на ICMP. Например 192.168.1.1. Только IPv4; DF включён.','')
        if target is None:return True
        import ipaddress
        target=str(ipaddress.IPv4Address(target.strip()))
        raw=ask('Размеры ICMP payload','До 16 размеров через запятую, 0–8972 байт; 32 добавляется как контроль. 1472 + 28 = 1500 байт. Тайм-аут не доказывает MTU.',','.join(map(str,cfg.get('LabMTUSizes',netlab.DEFAULT_SIZES))))
        if raw is None:return True
        payloads=netlab.sizes(raw);snapshot=copy.deepcopy(cfg)
        return launch('ПРОВЕРКА MTU IPv4',lambda:netlab.mtu(snapshot,target,payloads,ui.stop))
    if key=='loopback_test':
        lan=ask('NAT Loopback: локальный сервис','RFC1918 IPv4 собственного сервиса за роутером, например 192.168.1.10.','')
        if lan is None:return True
        wan=ask('NAT Loopback: WAN','Публичный IPv4 того же сервиса; проверьте WAN роутера. CGNAT не подходит.',cfg.get('WANIPv4',''))
        if wan is None:return True
        port=ask('TCP-порт','Одинаковый порт внутри и снаружи, например 443. Выполняются только два TCP-соединения.',443,lambda v:v.isdigit() and 1<=int(v)<=65535)
        if port is None:return True
        snapshot=copy.deepcopy(cfg)
        return launch('NAT LOOPBACK / ДОСТУПНОСТЬ',lambda:netlab.loopback(snapshot,e,lan.strip(),wan.strip(),int(port)))
    if key=='outbox_test':
        path=e.Path(cfg['Database'])
        if not path.is_file():ui.status='Нет локальной SQLite-истории';return True
        store=observability.Store(path)
        mode=choose('Очередь доставки','Отчёты сохраняются до подтверждения UUID. Повтор только текущему коллектору и агенту.', [('status','Показать очередь'),('retry','Повторить до 10 доставок')])
        if mode is None:return True
        if mode=='status':return launch('ОЧЕРЕДЬ ДОСТАВКИ',store.pending)
        if cfg['NoSave']:raise ValueError('Повтор недоступен при отключённом сохранении')
        if not yes('Повтор доставки','Отправить ожидающие отчёты только текущему коллектору с токеном из окружения?'):return True
        snapshot=copy.deepcopy(cfg)
        return launch('ПОВТОР ДОСТАВКИ',lambda:store.deliver(snapshot,force=True,stop=ui.stop))
    if key=='theme':
        name=choose('Цветовая тема','Классическая тема сохраняет выбранный ранее дизайн. F2 — сохранить выбор.', [('classic','Классическая — тёмная, голубые рамки'),('contrast','Контрастная — чёрный фон, яркие рамки'),('amber','Янтарная — тёплые акценты')],cfg.get('UITheme','classic'))
        if name is not None:cfg['UITheme']=name; ui.status='Тема применена (F2 — сохранить)'
        return True
    if key=='wizard':
        scenario=choose('Мастер диагностики','Мастер только подготавливает параметры. F5 запустит проверку после подтверждения.', [('router','Роутер / DDNS: DNS, WAN, NAT, маршруты'),('vpn-direct','VPN: базовое измерение БЕЗ VPN'),('vpn-tunnel','VPN: измерение С VPN'),('website','Сайт: DNS, TCP 80/443, HTTP и TLS')])
        if scenario is None:return True
        domain=ask('Целевой домен','Имя без https:// и порта. Например: example.com или ваш DDNS.',cfg['Domain'],lambda v:ui.valid_value('Domain',v))
        if domain is None:return True
        router=None; wan=None
        if scenario=='router':
            def ip_or_empty(v):
                try:return not v.strip() or bool(e.ip(v.strip()))
                except ValueError:return False
            router=ask('DNS роутера','Введите адрес локального роутера, если он обслуживает DNS. Пример: 192.168.1.1. Пусто — пропустить.', '',ip_or_empty)
            if router is None:return True
            wan=ask('WAN IPv4','Адрес WAN из веб-интерфейса роутера, не LAN. Например: 100.64.1.2. Пусто — без оценки CGNAT.',cfg['WANIPv4'],lambda v:ui.valid_value('WANIPv4',v))
            if wan is None:return True
        new=lab.apply_scenario(cfg,scenario,router.strip() if router else None)
        # Не используем URL и ожидаемые IP от другого домена. Уведомления и коллектор включаются явно.
        from dashboard import update_value
        update_value(new,'Domain',domain,e)
        if wan is not None:update_value(new,'WANIPv4',wan,e)
        if new['Domain']!=cfg['Domain']:new.update(HTTPURLs=[],ExpectedIPs=[])
        new.update(Telegram=False,CollectorURL='')
        warning='VPN включите или отключите самостоятельно; сравнение доступно в истории SQLite.' if scenario.startswith('vpn') else 'Маршруты, прошивка и параметры роутера не меняются.'
        if not yes('Применить сценарий',warning+' Внешние IP-сервисы используются только при запуске. Локальные отчёты включены; Telegram и коллектор отключены для сценария. Применить?'):return True
        ui.cfg,_=ui_tools.validated(new,e); ui.status='Сценарий готов. F5 — запуск, F2 — сохранить.'
        return True
    if key=='catalog_edit':
        kind=choose('Редактор каталога DNS','Настройки остаются локальными до F2. Отключённые записи не участвуют в обычном опросе; явно заданный DNS может использоваться вручную.', [('add','Добавить DNS'),('edit','Редактировать DNS'),('toggle','Включить / отключить DNS'),('delete','Удалить DNS'),('reset','Восстановить каталог из config.json')])
        if kind is None:return True
        rows=copy.deepcopy(cfg['Resolvers'])
        if kind=='reset':
            if yes('Восстановить каталог','Локальные изменения каталога будут удалены после F2. Продолжить?'):
                original=json.loads((e.ROOT/'config.json').read_text(encoding='utf-8-sig'))['Resolvers']
                cfg['Resolvers']=lab.validate_catalog(original,e,cfg); ui.catalog_change='reset'; ui.status='Базовый каталог восстановлен. F2 — сохранить.'
            return True
        index=None
        if kind!='add':
            index=choose('Выберите резолвер','Все группы, включая отключённые.', [(i,('● ' if r.get('Enabled',True) else '○ ')+r['Name']+' / '+r['DNS']) for i,r in enumerate(rows)])
            if index is None:return True
        if kind=='toggle':rows[index]['Enabled']=not rows[index].get('Enabled',True)
        elif kind=='delete':
            if not yes('Удалить резолвер','Удалить '+rows[index]['Name']+' из личного каталога?'):return True
            rows.pop(index)
        else:
            row=copy.deepcopy(rows[index]) if index is not None else {'Name':'','DNS':'','Group':'Custom'}
            fields=[('Name','Название','Например: Домашний роутер'),('DNS','IP резолвера','IPv4, IPv6 или SYSTEM. Пример: 192.168.1.1'),('Port','Порт DNS','Пусто — порт по умолчанию 53. Пример: 5353'),('DoH','HTTPS endpoint','Пусто — не поддерживается. Пример: https://dns.google/dns-query'),('DoT','Имя TLS-сервера','Пусто — не поддерживается. Пример: dns.google'),('DoTPort','Порт DoT','Пусто — 853; например 853')]
            for field,title,hint in fields:
                val=ask(title,hint,row.get(field,''))
                if val is None:return True
                val=val.strip()
                if field in ('Port','DoTPort'):
                    if val:row[field]=int(val)
                    else:row.pop(field,None)
                elif field in ('DoH','DoT') and not val:row.pop(field,None)
                else:row[field]=val
            group=choose('Группа DNS','Выберите категорию.',[(g,g) for g in e.GROUPS if g!='All'],row['Group'])
            if group is None:return True
            row['Group']=group
            if index is None:rows.append(row)
            else:rows[index]=row
        cfg['Resolvers']=lab.validate_catalog(rows,e,cfg); ui.catalog_change='override'; ui.status='Каталог изменён. F2 — сохранить в локальном конфиге.'
        return True
    if key=='system_dns_test':
        expected=ask('Аудит системных DNS','Ожидаемые IP через запятую. Пример: 10.0.0.1,10.0.0.2. Пусто — только список. Локальный прокси и браузерный DoH могут отличаться; это НЕ тест утечки.',','.join(cfg.get('ExpectedSystemDNS',[])),lambda v:ui.valid_value('ExpectedSystemDNS',v))
        if expected is None:return True
        cfg['ExpectedSystemDNS']=list(dict.fromkeys(e.ip(x) for x in e.split(expected)))
        data=lab.system_dns_audit(cfg['ExpectedSystemDNS'],e)
        ui.view='lab'; ui.view_lines=['АУДИТ СИСТЕМНЫХ DNS','',*json.dumps(data,ensure_ascii=False,indent=2).splitlines()]; ui.lab_results['lab']=ui.view_lines; ui.focus_name='work';return True
    if key=='dns64_test':
        if not yes('Проверка DNS64 / NAT64','Запросить AAAA ipv4only.arpa через настроенный системный DNS? Проверка выявляет возможный префикс, но не тестирует доступность NAT64.'):return True
        snapshot=copy.deepcopy(cfg)
        ui.start_lab('DNS64',lambda: ['DNS64 / NAT64','',*json.dumps(lab.dns64_check(snapshot,e),ensure_ascii=False,indent=2).splitlines()]); return True
    row=ui.selected_query()
    if not row or not ui.scan_cfg:ui.status='Выберите строку текущего измерения DNS';return True
    if key=='latency_history':
        snapshot=ui.scan_cfg; path=e.Path(snapshot['Database'])
        if not path.is_file():ui.status='Нет SQLite-истории: включите SQLite и выполните проверки';return True
        ui.view='lab'; ui.view_lines=lab.history_lines(lab.history_samples(observability.Store(path),snapshot,row));ui.lab_results['lab']=ui.view_lines;ui.focus_name='work'; return True
    if key=='benchmark':
        n=ask('Число измерений','2–30 последовательных запросов на транспорт. Пример: 10. p95 при малой выборке близок к максимуму. F8 — остановка после текущего запроса.',10,lambda v:v.isdigit() and 2<=int(v)<=30)
        if n is None:return True
        mode=choose('Транспорт бенчмарка','Запросы используют настройки исходной проверки. Повторный замер может попасть в кеш.', [('one','Исходный транспорт'),('all','Все поддерживаемые транспорты')])
        if mode is None:return True
        snapshot=copy.deepcopy(ui.scan_cfg); jobs=ui_tools.retry_jobs(snapshot,ui.scan_servers,row,mode=='all'); ui.benchmark_rows=[]; ui.benchmark_total=len(jobs)*int(n); ui.benchmark_domain=snapshot['Domain']
        def run():
            def sample(q):
                with ui.lock:ui.benchmark_rows.append(q);ui.revision+=1
                if ui.app:ui.app.invalidate()
            lab.benchmark(snapshot,jobs,int(n),e.query,ui.stop,sample)
            return lab.benchmark_lines(ui.benchmark_rows,e,ui.benchmark_total,ui.benchmark_domain)
        ui.start_lab('Бенчмарк',run,view='benchmark');return True
    raise ValueError('Неизвестное действие лаборатории')
