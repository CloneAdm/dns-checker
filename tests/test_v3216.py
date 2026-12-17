import sqlite3
import pytest
from queue_selection import candidates


@pytest.fixture
def db():
    with sqlite3.connect(':memory:') as conn:
        conn.execute('CREATE TABLE runs (id TEXT PRIMARY KEY, agent TEXT NOT NULL)')
        for table in ('notifications', 'telegram_outbox'):
            conn.execute(f'CREATE TABLE {table} (id TEXT PRIMARY KEY, target TEXT NOT NULL, state TEXT NOT NULL, next_try REAL NOT NULL, last_error TEXT NOT NULL, created REAL NOT NULL)')
        yield conn


def add(db, table, id, *, state='PENDING', next_try=0, error='', created=0, target='destination', agent='local'):
    db.execute('INSERT OR IGNORE INTO runs VALUES (?,?)', (id,agent))
    db.execute(f'INSERT INTO {table} VALUES (?,?,?,?,?,?)', (id,target,state,next_try,error,created))


@pytest.mark.parametrize('table,error',[('notifications','IN_FLIGHT'),('telegram_outbox','IN_FLIGHT'),('telegram_outbox','RATE_LIMIT')])
def test_force_does_not_starve_eligible_notifications(db,table,error):
    for i in range(12):
        add(db,table,f'blocked-{i:02}',next_try=120,error=error)
    add(db,table,'ready',created=10)
    add(db,table,'future',next_try=101,created=11)
    assert candidates(db,table,'destination','local',100,True) == ['ready','future']
    assert candidates(db,table,'destination','local',100) == ['ready']


def test_notification_candidate_filters_and_order(db):
    table = 'telegram_outbox'
    for id in ('z','b','a','c'):
        add(db,table,id,created=1)
    add(db,table,'expired',next_try=100,error='IN_FLIGHT',created=0)
    add(db,table,'wrong-agent',agent='other')
    add(db,table,'wrong-target',target='other')
    add(db,table,'sent',state='DELIVERED')
    add(db,table,'too-far',next_try=3701)
    assert candidates(db,table,'destination','local',100) == ['expired','a','b']
    assert candidates(db,table,'destination','local',100,True) == ['expired','a','b','c','z']


def test_notification_candidate_rejects_unknown_table(db):
    with pytest.raises(KeyError):
        candidates(db,'runs','destination','local',100)
