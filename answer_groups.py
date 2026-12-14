"""Группировка определённых DNS-ответов без предположения о правильности большинства."""
from collections import defaultdict


def analyze(queries):
    """Сравнивает наборы адресов отдельно по типам; TTL и порядок не влияют."""
    groups = defaultdict(list)
    unknown = defaultdict(int)
    for q in queries:
        kind = q['Type']
        if q['Status'] not in ('OK', 'NXDOMAIN', 'NO_RECORDS'):
            unknown[kind] += 1
            continue
        groups[(kind, q['Status'], tuple(sorted(q['Records'])))].append(q)
    rows = []
    types = sorted({q['Type'] for q in queries})
    for kind in types:
        matches = [(status, ips, entries) for (t, status, ips), entries in groups.items() if t == kind]
        total = sum(len(entries) for _, _, entries in matches)
        for status, ips, entries in sorted(matches, key=lambda x: (-len(x[2]), x[0], x[1])):
            rows.append(dict(Type=kind, Status=status, IPs=list(ips), Count=len(entries),
                             Resolvers=len({(q.get('DNS', q.get('Provider')), q.get('ResolverPort', 53)) for q in entries}),
                             Share=round(100*len(entries)/total, 1),
                             Members=[dict(Provider=q.get('Provider',''), DNS=q.get('DNS',''), Transport=q.get('Transport',''), TTL=q['Records']) for q in entries]))
    counts = {kind:sum(r['Type']==kind for r in rows) for kind in types}
    # Отдельно сравниваем разные резолверы при одинаковом запрошенном транспорте.
    cohorts = defaultdict(list)
    for entries in groups.values():
        for q in entries:
            cohorts[(q['Type'],q.get('Transport',''))].append(q)
    compared, divergent = set(), set()
    for (kind,transport), entries in cohorts.items():
        identities={(q.get('DNS',q.get('Provider')),q.get('ResolverPort',53)) for q in entries}
        if len(identities)<2: continue
        compared.add(kind)
        if len({(q['Status'],tuple(sorted(q['Records']))) for q in entries})>1: divergent.add(kind)
    return dict(Groups=rows, Counts=counts, Unknown=dict(unknown),
                DivergentTypes=[kind for kind,n in counts.items() if n>1],
                ComparedTypes=sorted(compared), CrossResolverDivergentTypes=sorted(divergent))
