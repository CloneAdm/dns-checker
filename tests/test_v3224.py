import sqlite3
import pytest
from queue_selection import candidates, eligible_row


@pytest.fixture(params=['notifications', 'telegram_outbox'])
def queued(request):
    table = request.param
    with sqlite3.connect(':memory:') as conn:
        conn.row_factory = sqlite3.Row
        conn.execute('CREATE TABLE runs (id TEXT PRIMARY KEY, agent TEXT NOT NULL)')
        conn.execute(f'CREATE TABLE {table} (id TEXT PRIMARY KEY, target TEXT NOT NULL, state TEXT NOT NULL, next_try REAL NOT NULL, last_error TEXT NOT NULL, created REAL NOT NULL)')
        conn.execute('INSERT INTO runs VALUES (?,?)', ('a','local'))
        conn.execute(f'INSERT INTO {table} VALUES (?,?,?,?,?,?)', ('a','destination','PENDING',0,'',1))
        yield conn, table


@pytest.mark.parametrize('change', ['target','agent','state','lease','future'])
def test_notification_rechecks_selection_under_transaction(queued, change):
    conn, table = queued
    assert candidates(conn, table, 'destination', 'local', 100, True) == ['a']
    if change == 'agent':
        conn.execute('UPDATE runs SET agent=?', ('other',))
    elif change == 'target':
        conn.execute(f'UPDATE {table} SET target=?', ('other',))
    elif change == 'state':
        conn.execute(f'UPDATE {table} SET state=?', ('DELIVERED',))
    elif change == 'lease':
        conn.execute(f'UPDATE {table} SET last_error=?,next_try=?', ('IN_FLIGHT',120))
    else:
        conn.execute(f'UPDATE {table} SET next_try=?', (3701,))
    conn.commit()
    conn.execute('BEGIN IMMEDIATE')
    assert eligible_row(conn, table, 'a', 'destination', 'local', 100, True) is None
    assert candidates(conn, table, 'destination', 'local', 100, True) == []


def test_notification_eligible_row_matches_selection(queued):
    conn, table = queued
    conn.execute(f'UPDATE {table} SET next_try=101')
    conn.commit()
    conn.execute('BEGIN IMMEDIATE')
    assert eligible_row(conn, table, 'a', 'destination', 'local', 100) is None
    assert eligible_row(conn, table, 'a', 'destination', 'local', 100, True)['id'] == 'a'
    assert eligible_row(conn, table, 'missing', 'destination', 'local', 100, True) is None
