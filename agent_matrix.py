"""Сравнение последних измерений нескольких агентов для одной задачи."""
import datetime as dt
import ipaddress
from collections import Counter
from observability import NAME


def latest_matrix(store,domain,profile,max_age=3600):
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(profile,str) or not NAME.fullmatch(profile):raise ValueError('Некорректный профиль')
    if not isinstance(domain,str) or not domain or len(domain)>253 or any(not c.isprintable() or c.isspace() for c in domain):raise ValueError('Некорректный домен')
    if type(max_age) is not int or not 60<=max_age<=604800:raise ValueError('Возраст 60–604800 секунд')
    now=dt.datetime.now(dt.timezone.utc)
    cutoff=(now-dt.timedelta(seconds=max_age)).isoformat()
    # Один последний отчёт на агента; время получения, а не произвольная дата агента.
    from strict_json import loads
    from observability import validate_report,MAX_REPORT
    matrix={};provenance={};agents=[];invalid=[];invalid_names=0;sampled=0;agents_truncated=False
    with store.connect() as c:
        # Один запрос, одна read-транзакция; читаем по строке, не 50 больших JSON сразу.
        meta=c.execute('SELECT id,agent,received,queries,successful,ips,payload FROM (SELECT id,agent,received,queries,successful,ips,CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END AS payload,row_number() OVER(PARTITION BY agent ORDER BY received DESC,id DESC) AS n FROM runs WHERE domain=? AND profile=? AND received>=? AND received<=?) WHERE n=1 ORDER BY agent LIMIT 51',(MAX_REPORT,domain,profile,cutoff,now.isoformat()))
        for m in meta:
            checkpoint()
            if sampled>=50:agents_truncated=True;break
            sampled+=1
            if not isinstance(m['agent'],str) or not NAME.fullmatch(m['agent']):
                invalid_names+=1;continue
            agents.append({k:m[k] for k in m.keys() if k not in ('payload','ips')}); per={}; per_provenance={}
            try:
                payload=loads(m['payload']);validate_report(payload)
                summary=payload['Summary']
                if (summary['Domain'],summary['Queries'],summary['Successful'],summary['UniqueIPs'])!=(domain,m['queries'],m['successful'],m['ips']):raise ValueError('Индекс и отчёт не согласованы')
            except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
                invalid.append(m['agent']);continue
            try:
                for q in payload['Queries']:
                    checkpoint()
                    resolver=q['DNS'] if q['DNS']=='SYSTEM' else str(ipaddress.ip_address(q['DNS']))
                    key=(resolver,q['Type'],q['Transport'],q.get('ResolverPort',53))
                    addresses=[ipaddress.ip_address(ip) for ip in q['Records']]
                    normalized={str(ip) for ip in addresses}
                    if q['Type'] not in ('A','AAAA') or any(ip.version!=(4 if q['Type']=='A' else 6) for ip in addresses) or len(normalized)!=len(addresses) or bool(addresses)!=(q['Status']=='OK'):
                        value=('AMBIGUOUS',())
                    else:value=(q['Status'],tuple(sorted(normalized)))
                    actual=q.get('ActualTransport',q['Transport']);endpoint=q.get('Endpoint','')
                    if not isinstance(actual,str) or not isinstance(endpoint,str) or len(actual)>64 or len(endpoint)>2048 or not actual.isprintable() or (endpoint and not endpoint.isprintable()):
                        value=('AMBIGUOUS',());actual='';endpoint=''
                    per.setdefault(key,[]).append(value)
                    per_provenance.setdefault(key,[]).append((actual,endpoint))
            except (ValueError,TypeError,KeyError):
                invalid.append(m['agent']);continue
            for key,answers in per.items():
                # Даже одинаковые повторные строки неоднозначны по идентичности измерения.
                value=answers[0] if len(answers)==1 else ('AMBIGUOUS',())
                matrix.setdefault(key,{})[m['agent']]=value
                provenance.setdefault(key,{})[m['agent']]=per_provenance[key][0] if len(answers)==1 else ('','')
    rows=[]
    for key,values in sorted(matrix.items())[:2000]:
        checkpoint()
        comparable=[v for v in values.values() if v[0] in ('OK','NXDOMAIN','NO_RECORDS')]
        counts=Counter(comparable)
        cohorts={}
        for agent,value in sorted(values.items()):
            if value[0] in ('OK','NXDOMAIN','NO_RECORDS'):
                cohorts.setdefault(provenance[key][agent],{})[agent]=value
        groups=[]
        for (actual,endpoint),members in sorted(cohorts.items()):
            variants=len(set(members.values()))
            groups.append({'ActualTransport':actual,'Endpoint':endpoint,'Agents':list(members),'Variants':variants,'Status':'DIFFERENT' if variants>1 else 'SAME' if len(members)>1 else 'INCONCLUSIVE'})
        matched=sum(len(g['Agents']) for g in groups if len(g['Agents'])>1)
        status='DIFFERENT' if any(g['Status']=='DIFFERENT' for g in groups) else 'SAME' if len(groups)==1 and matched>=2 else 'INCONCLUSIVE'
        missing=sorted(a['agent'] for a in agents if a['agent'] not in values)
        rows.append({'DNS':key[0],'Type':key[1],'Transport':key[2],'Port':key[3],'Agents':values,'Comparable':len(comparable),'Groups':len(counts),'MatchedAgents':matched,'ProvenanceGroups':groups,'MissingAgents':missing,'Partial':bool(missing) or len(comparable)!=len(values) or len(groups)>1,'Status':status})
    checkpoint()
    return {'Domain':domain,'Profile':profile,'MaxAgeSeconds':max_age,'Agents':agents,'InvalidAgents':invalid,'InvalidSampledNames':invalid_names,'Rows':rows,'Truncated':agents_truncated or len(matrix)>2000,'Note':'Максимум 50 агентов и 2000 строк; сравнение последних полученных отчётов, не синхронное измерение. Различие не доказывает блокировку.'}
