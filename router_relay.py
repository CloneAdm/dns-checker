"""Передача локально скопированного TSV через надёжную очередь агента."""
import uuid
from observability import collector_address
from router_import import read


def enqueue(store, engine, path, domain, agent, profile, measurement_id, collector):
    from cancellation import checkpoint
    from observability import NAME
    checkpoint()
    if not all(isinstance(v,str) and NAME.fullmatch(v) for v in (agent,profile)):
        raise ValueError('Некорректный агент или профиль')
    if not isinstance(measurement_id,str):raise ValueError('Некорректный UUID')
    ident = str(uuid.UUID(measurement_id))
    target = collector_address(collector)
    report = read(path, domain, engine)
    report['Summary']['Source'] = 'router-relay'
    # Не меняем payload при повторном импорте одного измерения.
    report['Note'] += ' Передача через локальную очередь; время получения не является временем измерения.'
    checkpoint()
    with store.connect() as c:
        previous = c.execute('SELECT collector FROM outbox WHERE id=?', (ident,)).fetchone()
        if previous and previous[0] != target:
            raise ValueError('Этот UUID ожидает доставки другому коллектору')
    checkpoint()
    ident = store.put(report, agent, profile, run_id=ident, collector=target)
    return {'ID': ident, 'Status': 'QUEUED', 'Summary': report['Summary']}
