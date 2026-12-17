"""Select notification candidates without starving eligible rows behind live leases."""


TABLES = {
    'notifications': ('IN_FLIGHT',),
    'telegram_outbox': ('IN_FLIGHT', 'RATE_LIMIT'),
}


def _eligible(table, target, agent, now, force):
    protected = TABLES[table]
    marks = ','.join('?' for _ in protected)
    sql = (f'FROM {table} q JOIN runs r ON q.id=r.id '
           'WHERE q.target=? AND r.agent=? AND q.state=? AND q.next_try<=? '
           f'AND NOT (q.last_error IN ({marks}) AND q.next_try>?)')
    args = (target, agent, 'PENDING', now+(3600 if force else 0), *protected, now)
    return sql, args


def candidates(conn, table, target, agent, now, force=False):
    sql, args = _eligible(table, target, agent, now, force)
    return [row[0] for row in conn.execute('SELECT q.id '+sql+' ORDER BY q.created,q.id LIMIT ?', (*args, 10 if force else 3))]


def eligible_row(conn, table, ident, target, agent, now, force=False):
    """Recheck all eligibility predicates inside the caller's write transaction."""
    sql, args = _eligible(table, target, agent, now, force)
    return conn.execute('SELECT q.* '+sql+' AND q.id=?', (*args, ident)).fetchone()
