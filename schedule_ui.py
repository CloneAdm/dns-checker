"""Локальный редактор расписания и запуск в основном TUI."""
import copy
import json
from prompt_toolkit.shortcuts import input_dialog, radiolist_dialog, yes_no_dialog
import scheduler


def action(ui):
    from runtime_paths import from_cfg
    e=ui.engine; cfg=copy.deepcopy(ui.cfg); path=from_cfg(cfg,e.ROOT).schedule
    def choose(title,text,options):
        return ui.run_dialog(radiolist_dialog(title=title,text=text,values=options,ok_text='Выбрать',cancel_text='Отмена',style=ui.style))
    def ask(title,text,default=''):
        return ui.run_dialog(input_dialog(title=title,text=text,default=str(default),ok_text='Применить',cancel_text='Отмена',style=ui.style))
    from web_schedule import read as read_schedule
    original=read_schedule(path,e);jobs=original['Jobs']
    mode=choose('Расписание мониторинга',f'Локальный файл: {path}. Задач: {len(jobs)}. DNS и явно настроенные ICMP/TCP/HTTPS, SQLite; отдельная фоновая задача.', [('list','Просмотр задач'),('edit','Добавить / изменить задачу'),('remove','Удалить задачу'),('run','Запустить расписание')])
    if mode is None:return True
    if mode=='list':
        ui.view='lab';ui.view_lines=['РАСПИСАНИЕ',*json.dumps(jobs,ensure_ascii=False,indent=2).splitlines()];ui.lab_results['lab']=ui.view_lines;ui.focus_name='work';return True
    if mode=='edit':
        name=ask('Имя задачи','Уникальное имя без пробелов; существующее имя заменяет задачу.','home-ddns')
        if name is None:return True
        old=next((j for j in jobs if j['name']==name),{})
        domain=ask('Домен','Одно имя, например example.com.',old.get('domain',cfg['Domain']))
        if domain is None:return True
        interval=ask('Интервал','От 30 до 86400 секунд.',old.get('interval',300))
        if interval is None:return True
        group=choose('Группа DNS','Выберите группу; Custom использует текущий список своих DNS.',[(x,x) for x in e.GROUPS])
        if group is None:return True
        kind=choose('Тип записей','A — IPv4, AAAA — IPv6, Both — оба.',[(x,x) for x in e.TYPES])
        if kind is None:return True
        transport=choose('Транспорт','Auto — UDP с TCP при усечении; All — доступные транспорты.',[(x,x) for x in e.TRANSPORTS])
        if transport is None:return True
        extra=ask('Дополнительные проверки','JSON: например {"icmp":true,"http":true,"ports":[443]}; {} — только DNS. notify и collector — явное разрешение доставки по текущей конфигурации.',json.dumps({k:old[k] for k in ('icmp','http','ports','notify','collector') if k in old}))
        if extra is None:return True
        from strict_json import loads
        extra=loads(extra)
        if not isinstance(extra,dict) or set(extra)-{'icmp','http','ports','notify','collector'}:raise ValueError('Допустимы icmp, http, ports, notify, collector')
        new={'name':name,'domain':domain,'interval':int(interval),'group':group,'type':kind,'transport':transport,**extra}
        with scheduler.exclusive(path):
            if read_schedule(path,e)['Revision']!=original['Revision']:raise ValueError('Расписание изменилось; откройте редактор заново')
            scheduler.save(path,[j for j in jobs if j['name']!=name]+[new],e)
        ui.status='Расписание сохранено локально';return True
    if not jobs:raise ValueError('Сначала добавьте задачу')
    if mode=='remove':
        name=choose('Удаление','Выберите задачу; отчёты SQLite сохранятся.',[(j['name'],j['name']) for j in jobs])
        if name is None:return True
        if not ui.run_dialog(yes_no_dialog(title='Подтверждение',text='Удалить задачу '+name+'?',yes_text='Удалить',no_text='Остаться',style=ui.style),safe_exit=True):return True
        left=[j for j in jobs if j['name']!=name]
        with scheduler.exclusive(path):
            if read_schedule(path,e)['Revision']!=original['Revision']:raise ValueError('Расписание изменилось; откройте редактор заново')
            if left:scheduler.save(path,left,e)
            else:path.unlink()
        ui.status='Задача удалена';return True
    if cfg['NoSave']:raise ValueError('Расписание требует сохранения SQLite; отключите NoSave')
    raw=ask('Циклы','0 — непрерывно до F8, 1 — один цикл каждой задачи.','1')
    if raw is None:return True
    cycles=int(raw)
    if not 0<=cycles<=10000:raise ValueError('Циклы: 0–10000')
    concurrency=ask('Параллельность','1 — последовательный режим; 2–4 независимые задачи. Бюджет расписания — 16 DNS-потоков; основной запуск может выполняться отдельно.','1')
    if concurrency is None:return True
    concurrency=int(concurrency)
    if not 1<=concurrency<=4:raise ValueError('Параллельность: 1–4')
    if ui.schedule_tasks.active():raise ValueError('Расписание уже выполняется')
    cfg['Workers']=min(cfg['Workers'],16//concurrency)
    stop=ui.schedule_tasks.stop
    ui.schedule_events=[]
    def work():
        from observability import Store
        store=Store(cfg['Database']);events=[]
        def emit(event):
            events.append(json.dumps(event,ensure_ascii=False));del events[:-200]
            with ui.lock:
                ui.schedule_events=list(events)
                ui.revision+=1
            if ui.app:ui.app.invalidate()
        with scheduler.exclusive(path):
            if read_schedule(path,e)['Revision']!=original['Revision']:raise ValueError('Расписание изменилось; откройте редактор заново')
            execute=lambda j:scheduler.execute_dns(cfg,e,j,store,stop)
            if concurrency>1:
                from parallel_schedule import run
                result=run(jobs,execute,cycles,stop,emit,workers=concurrency)
            else:result=scheduler.run(jobs,execute,cycles,stop,emit=emit)
        with ui.lock:ui.schedule_events=[*events,json.dumps(result,ensure_ascii=False)]
        if ui.app:ui.app.invalidate()
    ui.schedule_tasks.start('Расписание',work);ui.view='task_status';ui.focus_name='work';return True
