"""Локальный жизненный цикл наблюдений; подтверждение не доказывает устранение причины."""
import datetime as dt

STATES=('OPEN','ACK','CLOSED')
TRANSITIONS={'OPEN':{'ACK','CLOSED'},'ACK':{'OPEN','CLOSED'},'CLOSED':{'OPEN'}}


def schema(c):
    c.execute("CREATE TABLE IF NOT EXISTS incident_actions (seq INTEGER PRIMARY KEY, run_id TEXT NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL, changed TEXT NOT NULL, note TEXT NOT NULL, FOREIGN KEY(run_id,kind) REFERENCES incidents(run_id,kind) ON DELETE CASCADE)")
    c.execute('CREATE INDEX IF NOT EXISTS incident_actions_lookup ON incident_actions(run_id,kind,seq DESC)')


def _identity(ident,kind):
    if not isinstance(ident,str) or not 1<=len(ident)<=64 or not ident.isprintable() or not isinstance(kind,str) or not 1<=len(kind)<=64 or not kind.isprintable():
        raise ValueError('Некорректный идентификатор события')


def _validate_action(row):
    state,revision,changed,note=row['state'],row['revision'],row['changed'],row['note']
    if state not in STATES or type(revision) is not int or not 1<=revision<=2**63-1 or not isinstance(note,str) or len(note)>500 or any(not c.isprintable() for c in note):
        raise ValueError('Повреждённое состояние события; требуется аудит')
    try:
        if not isinstance(changed,str) or len(changed)>64:raise ValueError('timestamp')
        stamp=dt.datetime.fromisoformat(changed)
        if stamp.utcoffset()!=dt.timedelta(0) or stamp.isoformat()!=changed:raise ValueError('timestamp')
    except (ValueError,TypeError,OverflowError) as exc:
        raise ValueError('Повреждённое время события; требуется аудит') from exc


def _current(c,ident,kind):
    if not c.execute('SELECT 1 FROM incidents WHERE run_id=? AND kind=?',(ident,kind)).fetchone():raise ValueError('Событие не найдено')
    row=c.execute('SELECT state,seq AS revision,changed,note FROM incident_actions WHERE run_id=? AND kind=? ORDER BY seq DESC LIMIT 1',(ident,kind)).fetchone()
    if row is None:return 'OPEN',0
    _validate_action(row)
    return row['state'],row['revision']


def status(store,ident,kind):
    from cancellation import checkpoint
    checkpoint();_identity(ident,kind)
    with store.connect() as c:
        c.execute('BEGIN')
        state,revision=_current(c,ident,kind)
        checkpoint()
    return {'ID':ident,'Kind':kind,'State':state,'Revision':revision}


def change(store,ident,kind,state,note='',*,expected_revision=None):
    from cancellation import checkpoint
    checkpoint();_identity(ident,kind)
    if state not in STATES or not isinstance(note,str) or len(note)>500 or any(not c.isprintable() for c in note):raise ValueError('Статус ACK/CLOSED/OPEN и примечание до 500 символов без управляющих знаков')
    if expected_revision is not None and (type(expected_revision) is not int or not 0<=expected_revision<=2**63-1):
        raise ValueError('Некорректная ожидаемая ревизия')
    with store.connect() as c:
        c.execute('BEGIN IMMEDIATE')
        previous,revision=_current(c,ident,kind)
        if expected_revision is not None and revision!=expected_revision:
            raise ValueError('Состояние события изменилось; обновите ревизию')
        checkpoint()
        if previous==state:return {'ID':ident,'Kind':kind,'State':state,'Changed':False,'Revision':revision}
        if state not in TRANSITIONS[previous]:raise ValueError('Недопустимый переход состояния')
        cursor=c.execute('INSERT INTO incident_actions(run_id,kind,state,changed,note) VALUES(?,?,?,?,?)',(ident,kind,state,dt.datetime.now(dt.timezone.utc).isoformat(),note))
        result={'ID':ident,'Kind':kind,'State':state,'Changed':True,'Revision':cursor.lastrowid,'PreviousRevision':revision}
        checkpoint()
    return result


def history(store,ident,kind,limit=100):
    from cancellation import checkpoint
    checkpoint();_identity(ident,kind)
    if type(limit) is not int or not 1<=limit<=100:raise ValueError('Лимит истории: 1–100')
    with store.connect() as c:
        rows=[]
        for row in c.execute('SELECT state,changed,note,seq AS revision FROM incident_actions WHERE run_id=? AND kind=? ORDER BY seq DESC LIMIT ?',(ident,kind,limit)):
            checkpoint();_validate_action(row);rows.append(dict(row))
    checkpoint()
    return rows
