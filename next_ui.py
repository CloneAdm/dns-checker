"""Диалоги дополнительной лаборатории; основная раскладка не меняется."""
import copy
import json
import uuid
from runtime_paths import from_cfg
from pathlib import Path
from prompt_toolkit.shortcuts import input_dialog,radiolist_dialog,yes_no_dialog


def action(ui):
    cfg=copy.deepcopy(ui.cfg);e=ui.engine;style=ui.style
    def choose(title,text,options):return ui.run_dialog(radiolist_dialog(title=title,text=text,values=options,ok_text='Выбрать',cancel_text='Отмена',style=style))
    def ask(title,text,default=''):return ui.run_dialog(input_dialog(title=title,text=text,default=str(default),ok_text='Применить',cancel_text='Отмена',style=style))
    mode=choose('Дополнительная лаборатория','Измерения отдельно от основного отчёта; F8 — остановка между запросами или доменами.', [('batch','Несколько доменов — DNS'),('pmtu','Поиск границы PMTU'),('quic','DoQ / HTTP/3 (дополнительные зависимости)'),('dnssec','DNSSEC — подпись относительно доверенного DS'),('chain','DNSSEC — цепочка от корня'),('delegation','DNSSEC — отсутствие DS при делегировании'),('ddr','DDR — обнаружение защищённых DNS'),('ddr_verify','DDR — проверка TLS и IP SAN'),('doctor','Диагностика окружения'),('leak_log','DNS Leak — импорт журнала BIND'),('matrix','Матрица агентов SQLite'),('pack','Анонимный пакет диагностики'),('operations','Эксплуатация: SQLite, снимки, уведомления и правила')])
    if mode is None:return True
    def launch(title,fn):
        ui.start_lab(title,lambda:[title,'']+json.dumps(fn(),ensure_ascii=False,indent=2).splitlines());return True
    if mode=='doctor':
        from environment_doctor import inspect
        return launch('ДИАГНОСТИКА ОКРУЖЕНИЯ',lambda:inspect(e,cfg))
    if mode=='delegation':
        from trust_chain import probe
        name=ask('Имя делегирования','Имя дочерней зоны, для которой проверяется DS.',cfg['Domain'])
        if name is None:return True
        parent=ask('Родительская зона','Явная подписанная родительская зона. Для TLD укажите точку.')
        if parent is None:return True
        ds=ask('Доверенный корневой DS','Полная DS-запись из независимо доверенного источника; один DS.')
        if ds is None:return True
        resolver=ask('Резолвер','SYSTEM или IP резолвера.','SYSTEM')
        if resolver is None:return True
        return launch('DNSSEC DS / OPTOUT',lambda:probe(cfg,e,name.strip(),'DS',[ds.strip()],resolver.strip(),'Auto',negative=True,parent=parent.strip()))
    if mode=='ddr_verify':
        from ddr import verify_tls
        address=ask('Исходный IP DNS','Явный IP резолвера, который предоставил DDR. Пример: 1.1.1.1.')
        if address is None:return True
        target=ask('Имя TLS','Target из SVCB. Пример: dns.example.com. Проверяются цепочка, имя, исходный IP в SAN и ALPN.')
        if target is None:return True
        alpn=choose('ALPN','Проверка TLS и опциональный DNS-запрос; настройки ОС не меняются.', [('dot','DoT'),('h2','DoH HTTP/2'),('doq','DoQ (экспериментально)')])
        if alpn is None:return True
        port=ask('Порт TLS','Порт кандидата DDR: по умолчанию 853 для DoT/DoQ, 443 для DoH.',443 if alpn=='h2' else 853)
        if port is None:return True
        query=ask('DNS-запрос','Имя для A-запроса в проверенном соединении; пусто — только TLS.',cfg['Domain'])
        if query is None:return True
        path=None
        if alpn=='h2' and query.strip():
            path=ask('DoH POST-путь','Укажите явный путь из DDR без URI-шаблона, например /dns-query.','/dns-query')
            if path is None:return True
        return launch('DDR TLS / DNS',lambda:verify_tls(cfg,address.strip(),target.strip(),int(port),alpn,query=query.strip() or None,path=path))
    if mode=='leak_log':
        from leak_log import read
        zone=ask('Тестовая зона','Собственная делегированная тестовая зона. Пример: probe.example.com.')
        if zone is None:return True
        nonce=ask('Nonce','32 строчных hex-символа из tools leak-token, только для данного измерения.')
        if nonce is None:return True
        path=ask('Локальный журнал BIND','Файл запросов собственного авторитетного сервера; до 16 МБ.')
        if path is None:return True
        allowed=ask('Ожидаемые сети','IP или CIDR через запятую. Пусто — только наблюдения, без вывода об источниках.')
        if allowed is None:return True
        return launch('DNS LEAK / BIND',lambda:read(path,zone.strip(),nonce.strip(),[x.strip() for x in allowed.split(',') if x.strip()]))
    if mode=='operations':
        op=choose('Эксплуатация','Локальные инструменты. Снимки и резервные копии содержат персональные сетевые данные.', [('db','Проверить SQLite'),('audit','Аудит сводок SQLite'),('backup','Резервная копия SQLite'),('snapshot','Снимок локальной сети'),('diff','Сравнить снимки сети'),('notify','Журнал Webhook'),('rules','Правила для текущего отчёта')])
        if op is None:return True
        if op in ('db','audit','backup'):
            import database_tools as db
            source=Path(cfg['Database'])
            if op=='db':return launch('ЦЕЛОСТНОСТЬ SQLITE',lambda:db.inspect(source))
            if op=='audit':return launch('АУДИТ SQLITE',lambda:db.audit(source))
            if cfg['NoSave']:raise ValueError('Сохранение отключено')
            raw=ask('Новая резервная копия','Файл не должен существовать. Сохранит историю, очередь и события; не публикуйте его.',str(from_cfg(cfg,e.ROOT).data/('backup-'+uuid.uuid4().hex+'.sqlite3')))
            if raw is None:return True
            Path(raw).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            return launch('РЕЗЕРВНАЯ КОПИЯ SQLITE',lambda:db.backup(source,Path(raw)))
        if op in ('snapshot','diff'):
            import network_snapshot as ns
            if op=='snapshot':
                if cfg['NoSave']:raise ValueError('Сохранение отключено')
                raw=ask('Файл снимка','Новый JSON-файл. Содержит локальные IP и DNS.',str(from_cfg(cfg,e.ROOT).data/('network-'+uuid.uuid4().hex+'.json')))
                if raw is None:return True
                def capture():
                    path=Path(raw);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);return ns.capture(path)
                return launch('СНИМОК СЕТИ',capture)
            before=ask('Снимок до','Путь к JSON-снимку без VPN.')
            if before is None:return True
            after=ask('Снимок после','Путь к JSON-снимку с VPN.')
            if after is None:return True
            return launch('СРАВНЕНИЕ СЕТИ',lambda:ns.compare(ns.load(before),ns.load(after)))
        if op=='notify':
            import notification_queue as n
            from observability import Store
            if not Path(cfg['Database']).is_file():raise ValueError('Нет базы SQLite')
            return launch('ЖУРНАЛ WEBHOOK',lambda:n.status(Store(cfg['Database'])))
        if not ui.report:raise ValueError('Сначала выполните основной запуск')
        import report_rules as rr
        raw=ask('Файл правил','JSON. Пример: rules.example.json. Только оценка отчёта, никаких сетевых запросов.',str(e.ROOT/'rules.example.json'))
        if raw is None:return True
        current=copy.deepcopy(ui.report)
        return launch('ПРАВИЛА ОТЧЁТА',lambda:rr.evaluate(current,rr.load(raw)))
    if mode=='batch':
        from tools_cli import batch,domains
        raw=ask('Домены','До 20 имён через запятую. Используются текущие DNS, транспорты и типы записей. Пример: example.com,example.net.',cfg['Domain'])
        if raw is None:return True
        names=domains([raw],e)
        return launch('ПАКЕТНАЯ ПРОВЕРКА DNS',lambda:batch(cfg,e,names,ui.stop))
    if mode=='pmtu':
        from path_mtu import search
        address=ask('Адрес PMTU','IP собственного или разрешённого узла, отвечающего на ping. IPv6 — только Linux. Пример: 192.168.1.1.')
        if address is None:return True
        raw=ask('Максимальный размер','Полный размер пакета в байтах, например 1500. Поиск использует только явные сообщения о фрагментации.',1500)
        if raw is None:return True
        maximum=int(raw);return launch('ПОИСК PMTU',lambda:search(cfg,address.strip(),maximum,ui.stop))
    if mode=='quic':
        from secure_lab import quic_probe
        transport=choose('Транспорт QUIC','Требуется запуск uv run --extra quic python check_dns.py --tui.', [('DoQ','DNS over QUIC'),('H3','DNS over HTTPS/3')])
        if transport is None:return True
        address=ask('Адрес DNS','IP резолвера, поддерживающего выбранный транспорт.')
        if address is None:return True
        endpoint=ask('TLS endpoint','Для DoQ — имя TLS (dns.example.com); для H3 — HTTPS URL (https://dns.example.com/dns-query). Сертификат обязательно проверяется.')
        if endpoint is None:return True
        return launch('ЗАЩИЩЁННЫЙ DNS / QUIC',lambda:quic_probe(cfg,e,cfg['Domain'],'A',address.strip(),endpoint.strip(),transport))
    if mode=='ddr':
        from ddr import probe
        resolver=ask('Резолвер DDR','SYSTEM или IP. Только обнаружение SVCB; настройки DNS не меняются.',cfg.get('LabResolver','SYSTEM'))
        if resolver is None:return True
        return launch('КАНДИДАТЫ DDR',lambda:probe(cfg,e,resolver.strip()))
    if mode=='chain':
        from trust_chain import probe
        source=choose('Источник доверия','Получите данные независимо от проверяемого резолвера.', [('ds','Ввести DS вручную'),('xml','Локальный XML и доверенная SHA256'),('cms','Локальный XML, CMS DER и закреплённый CA')])
        if source is None:return True
        if source=='ds':
            anchor=ask('Корневой DS','Формат: тег алгоритм тип хеш. Несколько DS разделите точкой с запятой.')
            if anchor is None:return True
            load_anchors=lambda:[v.strip() for v in anchor.split(';') if v.strip()]
        else:
            xml=ask('XML корневой зоны','Путь к локальному root-anchors.xml.')
            if xml is None:return True
            if source=='xml':
                pin=ask('SHA256 XML','Независимо доверенная SHA256 XML, 64 hex-символа.')
                if pin is None:return True
                from root_anchors import load
                load_anchors=lambda:load(xml,pin.strip())
            else:
                signature=ask('Подпись CMS','Путь к detached CMS DER (.p7s).')
                if signature is None:return True
                ca=ask('CA-файл','Локальный доверенный CA для подписи IANA. Не системное хранилище.')
                if ca is None:return True
                pin=ask('SHA256 CA','Независимо доверенная SHA256 CA-файла.')
                if pin is None:return True
                from root_anchors import load_cms
                load_anchors=lambda:load_cms(xml,signature,ca,pin.strip())
        resolver=ask('Резолвер','SYSTEM или IP; резолвер должен передавать DNSSEC-данные.',cfg.get('LabResolver','SYSTEM'))
        if resolver is None:return True
        kind=choose('Тип записи','A или AAAA.', [('A','IPv4 / A'),('AAAA','IPv6 / AAAA')])
        if kind is None:return True
        negative=choose('Вид доказательства','Отрицательная проверка поддерживает конечные NODATA/NXDOMAIN после подписанной переадресации. Полный opt-out не реализован.', [(False,'Положительная запись и CNAME'),(True,'Отрицательное доказательство')])
        if negative is None:return True
        return launch('ЦЕПОЧКА DNSSEC',lambda:probe(cfg,e,cfg['Domain'],kind,load_anchors(),resolver.strip(),stop=ui.stop,negative=negative))
    if mode=='dnssec':
        from dnssec_lab import probe
        zone=ask('Зона DNSSEC','Имя зоны, подписывающей точную запись A. Не CNAME.',cfg['Domain'])
        if zone is None:return True
        ds=ask('Доверенный DS','Получите DS независимо из доверенного источника. Формат: тег алгоритм тип-дайджеста хеш. Не используйте неизвестный DS того же резолвера.')
        if ds is None:return True
        resolver=ask('Резолвер','SYSTEM или IP. Проверка положительной записи A, без полной цепочки от корня.',cfg.get('LabResolver','SYSTEM'))
        if resolver is None:return True
        return launch('ПРОВЕРКА ПОДПИСИ DNSSEC',lambda:probe(cfg,e,zone.strip(),ds.strip(),cfg['Domain'],'A',resolver.strip(),'Auto'))
    if mode=='matrix':
        from agent_matrix import latest_matrix
        from observability import Store
        path=Path(cfg['Database'])
        if not path.is_file():raise ValueError('Нет базы SQLite')
        profile=ask('Сетевой профиль','Сравниваются только последние отчёты одного домена и профиля за последний час.',cfg['NetworkProfile'])
        if profile is None:return True
        return launch('МАТРИЦА АГЕНТОВ',lambda:latest_matrix(Store(path),cfg['Domain'],profile))
    if not ui.report:raise ValueError('Сначала выполните основной запуск')
    if cfg['NoSave']:raise ValueError('Сохранение отчётов отключено')
    if not ui.run_dialog(yes_no_dialog(title='Диагностический пакет',text='Создать ZIP только с агрегатами задержек и статусов? IP, домены и настройки не включаются.',yes_text='Да',no_text='Остаться',style=style),safe_exit=True):return True
    from support_pack import create
    path=from_cfg(cfg,e.ROOT).resolve(cfg['OutputDir'],'output')/('support-'+uuid.uuid4().hex+'.zip');path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    result=create(path,ui.report);ui.status='Пакет: '+result['File'];return True
