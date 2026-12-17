"""Структурирование наблюдаемых маршрутов без вывода о причинах потерь."""
import ipaddress
import json
import math
import re


def ip(value):
    try:return str(ipaddress.ip_address(value.strip('()[]')))
    except (ValueError,AttributeError,TypeError):return None


TOOLS={'mtr','traceroute','traceroute6','tracert'}
MAX_OUTPUT=20000


def hops(route):
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(route,dict):return []
    output=route.get('Output',''); tool=route.get('Tool',''); rows=[]
    if not isinstance(tool,str) or tool not in TOOLS or not isinstance(output,str) or len(output)>MAX_OUTPUT:return []
    if tool=='mtr':
        from strict_json import loads
        try: items=loads(output)['report']['hubs']
        except (ValueError,KeyError,TypeError):return []
        if not isinstance(items,list) or len(items)>64:return []
        for h in items:
            checkpoint()
            if not isinstance(h,dict):continue
            n=h.get('count'); a=ip(h.get('host',''))
            if type(n) is not int or not 1<=n<=64:continue
            def num(k):
                v=h.get(k);return v if type(v) in (int,float) and 0<=v<=1e12 and math.isfinite(v) else None
            loss=num('Loss%'); avg=num('Avg')
            rows.append({'Hop':n,'IPs':[a] if a else [],'RTT_ms':[avg] if avg is not None and a else [],'Loss_pct':loss if loss is not None and loss<=100 else None})
    elif tool in ('traceroute','traceroute6','tracert'):
        for line in output.splitlines():
            checkpoint()
            m=re.match(r'^\s*(\d{1,2})\s+(.+)$',line)
            if not m or not 1<=int(m[1])<=64:continue
            ips=list(dict.fromkeys(a for token in m[2].split() if (a:=ip(token)) and ('.' in token or ':' in token)))
            # Windows может выводить <1 ms; это верхняя граница, не точный RTT.
            # Исключаем также верхние границы и знаки с пробелом: < 1 ms, - 3 ms.
            text=re.sub(r'[<+\-]\s*\d+(?:[.,]\d+)?\s*(?:ms|мс)\b',' ',m[2])
            times=[float(x.replace(',','.')) for x in re.findall(r'(?<![\d<.,+\-])\b(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b',text)]
            times=[x for x in times if math.isfinite(x) and 0<=x<=1e12]
            rows.append({'Hop':int(m[1]),'IPs':ips,'RTT_ms':times,'Loss_pct':None})
    from collections import Counter
    counts=Counter(r['Hop'] for r in rows)
    checkpoint()
    return sorted((r for r in rows if counts[r['Hop']]==1),key=lambda r:r['Hop'])[:64]


def compare(left,right):
    from cancellation import checkpoint
    from statistics import median
    checkpoint()
    if not isinstance(left,dict) or not isinstance(right,dict):
        return {'Status':'INCOMPARABLE','Changes':[]}
    target=ip(left.get('IP'));tool=left.get('Tool')
    if target is None or target!=ip(right.get('IP')) or not isinstance(tool,str) or tool not in TOOLS or tool!=right.get('Tool'):
        return {'Status':'INCOMPARABLE','Changes':[]}
    a={r['Hop']:r for r in hops(left)};b={r['Hop']:r for r in hops(right)}
    common=sorted(n for n in a.keys()&b.keys() if a[n]['IPs'] and b[n]['IPs'])
    changes=[];latency=[]
    for n in common:
        checkpoint()
        old,new=a[n],b[n]
        if set(old['IPs'])!=set(new['IPs']):
            changes.append({'Hop':n,'Before':old['IPs'],'After':new['IPs']})
        elif old['RTT_ms'] and new['RTT_ms']:
            x,y=median(old['RTT_ms']),median(new['RTT_ms'])
            latency.append({'Hop':n,'BeforeMedian_ms':x,'AfterMedian_ms':y,'Delta_ms':round(y-x,3)})
    # Missing TTLs in both samples are still unobserved, not evidence of agreement.
    maximum=max((*a,*b),default=0)
    missing=sorted(set(range(1,maximum+1))-set(common))
    reached=[any(target in v['IPs'] for v in rows.values()) for rows in (a,b)]
    return {'Status':'DIFFERENT' if changes else 'SAME_OBSERVED' if common else 'INCONCLUSIVE','Changes':changes,'ComparableHops':len(common),'UnobservedHops':missing,'TargetObservedBefore':reached[0],'TargetObservedAfter':reached[1],'Partial':bool(missing) or not all(reached),'LatencyComparisons':latency,'Note':'Сравниваются видимые IP и медианы наблюдаемых RTT; это не доказательство причины потерь или задержек.'}


def index_routes(report,limit=64):
    from cancellation import checkpoint
    checkpoint()
    if type(limit) is not int or not 1<=limit<=64:raise ValueError('Лимит маршрутов: 1–64')
    network=report.get('Network',{}) if isinstance(report,dict) else {}
    values=network.get('Routes',[]) if isinstance(network,dict) else []
    if not isinstance(values,list):return {},[],1,False
    indexed={};ambiguous=set();ignored=0
    for row in values[:limit]:
        checkpoint()
        target=ip(row.get('IP')) if isinstance(row,dict) else None
        tool=row.get('Tool') if isinstance(row,dict) else None
        if target is None or not isinstance(tool,str) or tool not in TOOLS:
            ignored+=1;continue
        key=target,tool
        if key in ambiguous:continue
        if key in indexed:
            indexed.pop(key);ambiguous.add(key)
        else:indexed[key]=row
    return indexed,sorted(ambiguous),ignored,len(values)>limit
