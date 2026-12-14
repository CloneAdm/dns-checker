"""Передача локально скопированного TSV через надёжную очередь агента."""
import uuid
from observability import collector_address
from router_import import read


def enqueue(store, engine, path, domain, agent, profile, measurement_id, collector):
    ident = str(uuid.UUID(measurement_id))
    target = collector_address(collector)
    report = read(path, domain, engine)
    report['Summary']['Source'] = 'router-relay'
    # Не меняем payload при повторном импорте одного измерения.
    report['Note'] += ' Передача через локальную очередь; время получения не является временем измерения.'
    with store.connect() as c:
        previous = c.execute('SELECT collector FROM outbox WHERE id=?', (ident,)).fetchone()
        if previous and previous[0] != target:
            raise ValueError('Этот UUID ожидает доставки другому коллектору')
    ident = store.put(report, agent, profile, run_id=ident, collector=target)
    return {'ID': ident, 'Status': 'QUEUED', 'Summary': report['Summary']}
