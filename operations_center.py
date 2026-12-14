"""Общая локальная сводка эксплуатации, без секретов и сетевых запросов."""
from pathlib import Path
from agent_health import inventory


def overview(store,expected=()):
    with store.connect() as c:
        reports=c.execute('SELECT count(*) FROM runs').fetchone()[0]
        outbox=c.execute('SELECT count(*) FROM outbox').fetchone()[0]
        queues={name:dict(c.execute('SELECT state,count(*) FROM '+table+' GROUP BY state')) for name,table in [('Webhook','notifications'),('Telegram','telegram_outbox')]}
        states=dict(c.execute("SELECT state,count(*) FROM (SELECT COALESCE((SELECT a.state FROM incident_actions a WHERE a.run_id=i.run_id AND a.kind=i.kind ORDER BY seq DESC LIMIT 1),'OPEN') state FROM incidents i) GROUP BY state"))
        latest=c.execute('SELECT max(received) FROM runs').fetchone()[0]
    return {'Reports':reports,'LatestReportUTC':latest,'ReportOutboxPending':outbox,'Notifications':{k:{'Pending':v.get('PENDING',0),'Delivered':v.get('DELIVERED',0)} for k,v in queues.items()},'Incidents':{k:states.get(k,0) for k in ('OPEN','ACK','CLOSED')},'Agents':inventory(store,expected=expected)['Agents'],'DatabaseBytes':Path(store.path).stat().st_size,'Note':'События и свежесть — наблюдения; не доказательство аварии.'}
