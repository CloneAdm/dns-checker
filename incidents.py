"""Наблюдаемые события DNS; отсутствие положительного ответа не доказывает аварию."""
import json


def _evidence(report):
    from cancellation import checkpoint
    from observability import measurement_key
    from answer_groups import canonical_signature
    if not isinstance(report,dict):return None
    s=report.get('Summary');queries=report.get('Queries');network=report.get('Network',{})
    if not isinstance(s,dict) or not isinstance(queries,list) or len(queries)>10000 or not isinstance(network,dict):return None
    domain=s.get('Domain');interface=network.get('Interface','')
    if not isinstance(domain,str) or not domain or len(domain)>253 or any(c.isspace() or not c.isprintable() for c in domain):return None
    def context(value,limit):
        if not isinstance(value,str) or len(value)>limit or (value and not value.isprintable()):raise ValueError('Некорректный контекст')
        return value
    rows={};addresses=set();positive=0
    try:
        interface=context(interface,256)
        for q in queries:
            checkpoint()
            if not isinstance(q,dict) or not isinstance(q.get('DNS'),str):return None
            status,ips=canonical_signature(q);key=measurement_key(q)
            if not isinstance(key[2],str) or not key[2] or len(key[2])>64 or not key[2].isprintable() or type(key[3]) is not int or not 1<=key[3]<=65535 or key in rows:return None
            addresses.update(ips);positive+=status=='OK'
            rows[key]=(status,frozenset(ips),context(q.get('Endpoint',''),2048),context(q.get('ActualTransport',''),64))
    except (ValueError,TypeError,KeyError,OverflowError):return None
    counters=(s.get('Queries'),s.get('Successful'),s.get('UniqueIPs'))
    if any(type(v) is not int for v in counters) or counters!=(len(rows),positive,len(addresses)):return None
    return domain,interface,rows,positive


def events(previous,current):
    from cancellation import checkpoint
    from answer_groups import DETERMINATE
    checkpoint()
    b=_evidence(current)
    if b is None:return []
    a=_evidence(previous) if previous is not None else None
    domain,interface,rows,positive=b
    comparable=bool(a is not None and a[:2]==b[:2] and rows and a[2].keys()==rows.keys() and all(a[2][k][2:]==rows[k][2:] for k in rows))
    result=[]
    if rows and not positive and (not comparable or a[3]>0):
        determinate=sum(v[0] in DETERMINATE for v in rows.values())
        result.append(('DNS_NO_POSITIVE',{'Queries':len(rows),'BaselineComparable':comparable,'Determinate':determinate,'Unknown':len(rows)-determinate}))
    if comparable:
        if a[3]==0 and positive:
            result.append(('DNS_POSITIVE_RETURNED',{'Successful':positive}))
        count=0
        for key,before in a[2].items():
            checkpoint()
            after=rows[key]
            count+=before[0] in DETERMINATE and after[0] in DETERMINATE and before[1]!=after[1]
        if count:result.append(('DNS_IP_CHANGED',{'ConfirmedChanges':count}))
    checkpoint()
    return result


def insert(c,run_id,received,agent,profile,domain,old,current):
    from cancellation import checkpoint
    for kind,detail in events(old,current):
        checkpoint()
        c.execute('INSERT OR IGNORE INTO incidents VALUES (?,?,?,?,?,?,?)',(run_id,kind,received,agent,profile,domain,json.dumps(detail)))
    checkpoint()
