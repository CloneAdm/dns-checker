"""Локальный эксплуатационный центр: безопасные операции с историей и очередями."""
import copy
import json
from runtime_paths import from_cfg
from pathlib import Path
from prompt_toolkit.shortcuts import input_dialog,radiolist_dialog,yes_no_dialog


def action(ui):
    cfg=copy.deepcopy(ui.cfg); e=ui.engine
    def choose(title,text,options):return ui.run_dialog(radiolist_dialog(title=title,text=text,values=options,ok_text='Выбрать',cancel_text='Отмена',style=ui.style))
    def ask(title,text,default=''):return ui.run_dialog(input_dialog(title=title,text=text,default=str(default),ok_text='Применить',cancel_text='Отмена',style=ui.style))
    def confirm(text):return ui.run_dialog(yes_no_dialog(title='Подтверждение',text=text,yes_text='Выполнить',no_text='Отмена',style=ui.style),safe_exit=True)
    mode=choose('Центр эксплуатации','Локальная история и очереди. Сетевые отправки — только по отдельному подтверждению.', [('overview','Общая сводка'),('availability','Статистика наблюдений'),('incident','Изменить статус события'),('telegram','Журнал Telegram'),('retry','Повторить доставку Telegram'),('backup','Создать и ротировать резервные копии'),('health','Состояние агентов')])
    if mode is None:return True
    if not Path(cfg['Database']).is_file():raise ValueError('Нет базы SQLite. Сначала выполните измерение с сохранением истории.')
    from observability import Store
    def launch(title,fn):
        ui.start_lab(title,lambda:[title,'']+json.dumps(fn(Store(cfg['Database'])),ensure_ascii=False,indent=2).splitlines());return True
    if mode=='overview':
        from operations_center import overview
        return launch('ЦЕНТР ЭКСПЛУАТАЦИИ',overview)
    if mode=='health':
        from agent_health import inventory
        return launch('СОСТОЯНИЕ АГЕНТОВ',inventory)
    if mode=='availability':
        from availability import summarize
        days=choose('Период','Доля успешных наблюдений, не SLA по времени.',[(1,'Сутки'),(7,'Неделя'),(30,'30 дней')])
        if days is None:return True
        agent=ask('Агент','Точное имя сохранённого агента.',cfg['AgentName'])
        if agent is None:return True
        profile=ask('Профиль','Точный сетевой профиль или имя задачи расписания.',cfg['NetworkProfile'])
        if profile is None:return True
        threshold=ask('Порог DNS','Минимальная доля положительных DNS-ответов, 0–100%.',75)
        if threshold is None:return True
        return launch('СТАТИСТИКА НАБЛЮДЕНИЙ',lambda store:summarize(store,agent,profile,cfg['Domain'],days,int(threshold)))
    if mode in ('telegram','retry'):
        import telegram_queue as tq
        if mode=='telegram':return launch('ЖУРНАЛ TELEGRAM',tq.status)
        if cfg['NoSave']:raise ValueError('Сохранение отключено')
        if not confirm('Отправить до десяти ожидающих сообщений только настроенному чату Telegram? Возможны повторные сообщения.'):return True
        return launch('ПОВТОР TELEGRAM',lambda store:tq.deliver(store,cfg,force=True))
    if mode=='backup':
        if cfg['NoSave']:raise ValueError('Сохранение отключено')
        directory=ask('Папка резервных копий','Приватная папка; копии содержат всю историю. Ротация удаляет только проверенные копии данного источника.',from_cfg(cfg,e.ROOT).data/'backups')
        if directory is None:return True
        keep=ask('Число копий','1–365; после успешной новой копии лишние управляемые копии будут удалены.',7)
        if keep is None or not confirm('Создать копию и выполнить ротацию в указанной папке?'):return True
        from backup_policy import rotate
        return launch('РЕЗЕРВНЫЕ КОПИИ',lambda store:rotate(store.path,directory,int(keep)))
    if cfg['NoSave']:raise ValueError('Сохранение отключено')
    store=Store(cfg['Database']);rows=store.incidents(100,domain=cfg['Domain'])
    if not rows:raise ValueError('Нет событий для текущего домена')
    selection=choose('События DNS','Выберите наблюдение; изменение статуса не меняет исходный отчёт.',[(i,f"{r['received'][:19]} {r['agent']} {r['kind']} [{r['state']}]") for i,r in enumerate(rows)])
    if selection is None:return True
    row=rows[selection]; state=choose('Новый статус','ACK — принято к рассмотрению; CLOSED — закрыто оператором; OPEN — открыто.',[(x,x) for x in ('ACK','CLOSED','OPEN')])
    if state is None:return True
    note=ask('Примечание','До 500 символов; без секретов.')
    if note is None or not confirm('Изменить статус выбранного события?'):return True
    from incident_center import change
    return launch('СТАТУС СОБЫТИЯ',lambda store:change(store,row['run_id'],row['kind'],state,note))
