"""Наблюдаемые события DNS; отсутствие положительного ответа не доказывает аварию."""
import json


def events(previous, current):
    from observability import measurement_key,measurement_addresses
    s=current['Summary']; result=[]
    def rows(report):
        out={}
        try:
            for q in report['Queries']:
                key=measurement_key(q)
                if key in out:return None  # неоднозначные записи
                out[key]=(q['Status'],frozenset(measurement_addresses(q)),q.get('Endpoint',''),q.get('ActualTransport',''))
        except (ValueError,TypeError,KeyError):return None
        return out
    def consistent(report):
        summary=report['Summary']; queries=report['Queries']
        return summary['Queries']==len(queries) and summary['Successful']==sum(q['Status']=='OK' for q in queries) and all((q['Status']=='OK')==bool(q['Records']) for q in queries)
    if not consistent(current):return result
    if previous is not None and not consistent(previous):previous=None
    a=rows(previous) if previous is not None else None; b=rows(current)
    if b is None:return result
    comparable=previous is not None and a is not None and b is not None and bool(a) and a.keys()==b.keys() and previous.get('Network',{}).get('Interface','')==current.get('Network',{}).get('Interface','')
    if comparable and any(a[k][2:]!=b[k][2:] for k in a):comparable=False
    if s['Queries'] and s['Successful']==0:
        if not comparable or previous['Summary']['Successful']>0:
            result.append(('DNS_NO_POSITIVE',{'Queries':s['Queries'],'BaselineComparable':comparable}))
    if comparable:
        old=previous['Summary']
        if old['Queries'] and old['Successful']==0 and s['Successful']>0:
            result.append(('DNS_POSITIVE_RETURNED',{'Successful':s['Successful']}))
        determinate={'OK','NXDOMAIN','NO_RECORDS'}
        count=sum(a[k][0] in determinate and b[k][0] in determinate and a[k][1]!=b[k][1] for k in a)
        if count:result.append(('DNS_IP_CHANGED',{'ConfirmedChanges':count}))
    return result


def insert(c, run_id, received, agent, profile, domain, old, current):
    for kind,detail in events(old,current):
        c.execute('INSERT OR IGNORE INTO incidents VALUES (?,?,?,?,?,?,?)',(run_id,kind,received,agent,profile,domain,json.dumps(detail)))
