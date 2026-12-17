"""Select notification candidates without starving eligible rows behind live leases."""


TABLES = {
    'notifications': ('IN_FLIGHT',),
    'telegram_outbox': ('IN_FLIGHT', 'RATE_LIMIT'),
}


def candidates(conn, table, target, agent, now, force=False):
    protected = TABLES[table]
    marks = ','.join('?' for _ in protected)
    sql = (f'SELECT q.id FROM {table} q JOIN runs r ON q.id=r.id '
           'WHERE q.target=? AND r.agent=? AND q.state=? AND q.next_try<=? '
           f'AND NOT (q.last_error IN ({marks}) AND q.next_try>?) '
           'ORDER BY q.created,q.id LIMIT ?')
    args = (target, agent, 'PENDING', now+(3600 if force else 0), *protected, now, 10 if force else 3)
    return [row[0] for row in conn.execute(sql, args)]
