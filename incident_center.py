"""Локальный жизненный цикл наблюдений; подтверждение не доказывает устранение причины."""
import datetime as dt


def schema(c):
    c.execute("CREATE TABLE IF NOT EXISTS incident_actions (seq INTEGER PRIMARY KEY, run_id TEXT NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL, changed TEXT NOT NULL, note TEXT NOT NULL, FOREIGN KEY(run_id,kind) REFERENCES incidents(run_id,kind) ON DELETE CASCADE)")
    c.execute('CREATE INDEX IF NOT EXISTS incident_actions_lookup ON incident_actions(run_id,kind,seq DESC)')


def change(store,ident,kind,state,note=''):
    if state not in ('ACK','CLOSED','OPEN') or not isinstance(note,str) or len(note)>500 or any(not c.isprintable() for c in note):raise ValueError('Статус ACK/CLOSED/OPEN и примечание до 500 символов без управляющих знаков')
    with store.connect() as c:
        c.execute('BEGIN IMMEDIATE')
        if not c.execute('SELECT 1 FROM incidents WHERE run_id=? AND kind=?',(ident,kind)).fetchone():raise ValueError('Событие не найдено')
        old=c.execute('SELECT state FROM incident_actions WHERE run_id=? AND kind=? ORDER BY seq DESC LIMIT 1',(ident,kind)).fetchone()
        previous=old[0] if old else 'OPEN'
        if previous not in ('OPEN','ACK','CLOSED'):raise ValueError('Повреждённое состояние события; требуется аудит')
        if previous==state:return {'ID':ident,'Kind':kind,'State':state,'Changed':False}
        if state not in {'OPEN':{'ACK','CLOSED'},'ACK':{'OPEN','CLOSED'},'CLOSED':{'OPEN'}}[previous]:raise ValueError('Недопустимый переход состояния')
        c.execute('INSERT INTO incident_actions(run_id,kind,state,changed,note) VALUES(?,?,?,?,?)',(ident,kind,state,dt.datetime.now(dt.timezone.utc).isoformat(),note))
    return {'ID':ident,'Kind':kind,'State':state,'Changed':True}


def history(store,ident,kind):
    with store.connect() as c:return [dict(r) for r in c.execute('SELECT state,changed,note FROM incident_actions WHERE run_id=? AND kind=? ORDER BY seq DESC LIMIT 100',(ident,kind))]
