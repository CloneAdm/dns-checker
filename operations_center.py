"""Общая локальная сводка эксплуатации, без секретов и сетевых запросов."""
from pathlib import Path
import datetime as dt
from agent_health import inventory


def overview(store,expected=(),now=None):
    from cancellation import checkpoint
    checkpoint()
    if now is None:now=dt.datetime.now(dt.timezone.utc)
    if not isinstance(now,dt.datetime) or now.utcoffset() is None:raise ValueError('Требуется время с часовым поясом')
    now=now.astimezone(dt.timezone.utc)
    def queue_health(c,table,filter_sql):
        # Только агрегаты, без тела сообщения, назначения или исходной ошибки.
        valid="typeof(next_try) IN ('integer','real') AND next_try BETWEEN 0 AND 253402300799 AND typeof(attempts)='integer' AND attempts>=0"
        row=c.execute(f"""SELECT count(*),
            coalesce(sum(CASE WHEN {valid} AND next_try<=? THEN 1 ELSE 0 END),0),
            coalesce(sum(CASE WHEN {valid} AND next_try>? AND last_error='IN_FLIGHT' THEN 1 ELSE 0 END),0),
            coalesce(sum(CASE WHEN {valid} AND next_try>? AND last_error<>'IN_FLIGHT' THEN 1 ELSE 0 END),0),
            coalesce(sum(CASE WHEN NOT ({valid}) THEN 1 ELSE 0 END),0)
            FROM {table} {filter_sql}""",(now.timestamp(),)*3).fetchone()
        return dict(zip(('Pending','Due','InFlight','Deferred','Invalid'),row))
    with store.connect() as c:
        c.execute('BEGIN')
        reports=c.execute('SELECT count(*) FROM runs').fetchone()[0]
        queues={name:dict(c.execute('SELECT state,count(*) FROM '+table+' GROUP BY state')) for name,table in [('Webhook','notifications'),('Telegram','telegram_outbox')]}
        checkpoint()
        health={'Collector':queue_health(c,'outbox',''),'Webhook':queue_health(c,'notifications',"WHERE state='PENDING'"),'Telegram':queue_health(c,'telegram_outbox',"WHERE state='PENDING'")}
        states=dict(c.execute("SELECT state,count(*) FROM (SELECT COALESCE((SELECT a.state FROM incident_actions a WHERE a.run_id=i.run_id AND a.kind=i.kind ORDER BY seq DESC LIMIT 1),'OPEN') state FROM incidents i) GROUP BY state"))
        latest=c.execute('SELECT max(received) FROM runs').fetchone()[0]
        agents=inventory(store,expected=expected,now=now,connection=c)
    checkpoint()
    return {'Reports':reports,'LatestReportUTC':latest,'ReportOutboxPending':health['Collector']['Pending'],'Notifications':{k:{'Pending':v.get('PENDING',0),'Delivered':v.get('DELIVERED',0)} for k,v in queues.items()},'QueueHealth':health,'InvalidNotificationStates':sum(n for v in queues.values() for k,n in v.items() if k not in ('PENDING','DELIVERED')),'Incidents':{k:states.get(k,0) for k in ('OPEN','ACK','CLOSED')},'InvalidIncidentStates':sum(n for k,n in states.items() if k not in ('OPEN','ACK','CLOSED')),'Agents':agents['Agents'],'AgentSampleTruncated':agents['Truncated'],'InvalidSampledAgents':agents['InvalidSampledAgents'],'InvalidExpectedAgents':agents['InvalidExpectedAgents'],'DatabaseBytes':Path(store.path).stat().st_size,'SnapshotUTC':now.isoformat(),'Note':'События и свежесть — наблюдения; не доказательство аварии. Очереди: Due — срок наступил, InFlight — активная аренда, Deferred — отложено, Invalid — повреждённые метаданные.'}
