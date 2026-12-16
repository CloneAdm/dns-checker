"""Доставка только для явно разрешивших её задач; ошибки не отменяют сохранение отчёта."""
from observability import compare_reports
from incidents import events
import notification_queue
import telegram_queue


def persist(store,cfg,job,report,stop=None):
    from cancellation import current as current_stop,Cancelled,scope
    if stop is None:stop=current_stop.get()
    def checkpoint():
        if stop is not None and stop.is_set():raise Cancelled('Проверка остановлена')
    checkpoint()
    if not isinstance(job,dict) or any(type(job.get(k,False)) is not bool for k in ('notify','collector')):
        raise ValueError('Флаги доставки должны быть логическими')
    current={**cfg,'NetworkProfile':job['name']}
    allow_notify=job.get('notify',False)
    allow_collector=job.get('collector',False) and bool(cfg.get('CollectorURL'))
    status={}; notification=None
    comparison=None
    if allow_notify:
        try:
            previous=store.latest(cfg['AgentName'],job['name'],job['domain'])
            if previous and any(k=='DNS_IP_CHANGED' for k,_ in events(previous,report)):
                comparison=compare_reports(previous,report)
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            # Не теряем новое измерение из-за повреждённой истории.
            status['History']='INCOMPARABLE'
    if allow_notify and cfg.get('Webhook'):
        try:notification=notification_queue.event(current,report,comparison)
        except ValueError:status['Webhook']='CONFIG_ERROR'
    telegram_notice=None
    if allow_notify and cfg.get('Telegram'):
        try:telegram_notice=telegram_queue.event(current,report,comparison)
        except ValueError:status['Telegram']='CONFIG_ERROR'
    checkpoint()
    with scope(stop):
        ident=store.put(report,cfg['AgentName'],job['name'],collector=cfg['CollectorURL'] if allow_collector else None,notification=notification,telegram_notice=telegram_notice)
    def attempt(key,fn):
        if stop is not None and stop.is_set():return
        try:
            with scope(stop):status[key]=fn()
        except Exception as exc:status[key]={'Error':type(exc).__name__}
    if allow_notify and cfg.get('Webhook') and 'Webhook' not in status:attempt('Webhook',lambda:notification_queue.deliver(store,current))
    if allow_notify and cfg.get('Telegram') and 'Telegram' not in status:attempt('Telegram',lambda:telegram_queue.deliver(store,current))
    if allow_collector:attempt('Collector',lambda:store.deliver(current,stop=stop))
    return ident,status
