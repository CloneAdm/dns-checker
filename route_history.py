"""Структурирование наблюдаемых маршрутов без вывода о причинах потерь."""
import ipaddress
import json
import math
import re

ROUTE_OUTPUT_LIMIT = 65536
MTR_OUTPUT_LIMIT = ROUTE_OUTPUT_LIMIT
ROUTE_TOOLS = ('mtr','traceroute','traceroute6','tracert')
MAX_HOP_VALUES = 64


def ip(value):
    if not isinstance(value,str) or not 1<=len(value)<=128 or not value.isprintable() or any(c.isspace() for c in value):
        return None
    if (value[0],value[-1]) in (('(',')'),('[',']')):
        value=value[1:-1]
    try:return str(ipaddress.ip_address(value))
    except ValueError:return None


def hops(route):
    if not isinstance(route,dict):return []
    output=route.get('StructuredOutput',route.get('Output','')); tool=route.get('Tool',''); rows=[]
    if not isinstance(output,str):return []
    if tool=='mtr':
        if len(output)>MTR_OUTPUT_LIMIT:return []
        from strict_json import loads
        try: items=loads(output)['report']['hubs']
        except (ValueError,KeyError,TypeError):return []
        if not isinstance(items,list) or len(items)>64:return []
        for h in items:
            if not isinstance(h,dict):continue
            n=h.get('count'); host=h.get('host'); a=ip(host)
            if type(n) is not int or not 1<=n<=64:continue
            if a is None and host not in ('???','*'):continue
            def num(k):
                v=h.get(k);return v if type(v) in (int,float) and 0<=v<=1e12 and math.isfinite(v) else None
            loss=num('Loss%'); avg=num('Avg')
            rows.append({'Hop':n,'IPs':[a] if a else [],'RTT_ms':[avg] if avg is not None and a else [],'Loss_pct':loss if loss is not None and loss<=100 else None})
    elif tool in ('traceroute','traceroute6','tracert'):
        if 'StructuredOutput' in route:
            if len(output)>ROUTE_OUTPUT_LIMIT:return []
        else:
            output=output[-20000:]
        for line in output.splitlines():
            m=re.match(r'^\s*(\d{1,2})\s+(.+)$',line)
            if not m or not 1<=int(m[1])<=64:continue
            ips=list(dict.fromkeys(a for token in m[2].split() if (a:=ip(token)) and ('.' in token or ':' in token)))
            # Windows может выводить <1 ms; это верхняя граница, не точный RTT.
            # Исключаем также верхние границы и знаки с пробелом: < 1 ms, - 3 ms.
            text=re.sub(r'[<+\-]\s*\d+(?:[.,]\d+)?\s*(?:ms|мс)\b',' ',m[2])
            times=[float(x.replace(',','.')) for x in re.findall(r'(?<![\d<.,+\-])\b(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b',text)]
            times=[x for x in times if math.isfinite(x) and 0<=x<=1e12]
            if len(ips)>MAX_HOP_VALUES or len(times)>MAX_HOP_VALUES:return []
            if not ips and not times and not re.search(r'(?<!\S)\*(?!\S)',m[2]):continue
            rows.append({'Hop':int(m[1]),'IPs':ips,'RTT_ms':times,'Loss_pct':None})
    from collections import Counter
    counts=Counter(r['Hop'] for r in rows)
    return sorted((r for r in rows if counts[r['Hop']]==1),key=lambda r:r['Hop'])[:64]


def compare(left,right):
    if not isinstance(left,dict) or not isinstance(right,dict):return {'Status':'INCOMPARABLE','Changes':[]}
    if any('Status' in r and r['Status'] not in ('OK','PARTIAL') for r in (left,right)):
        return {'Status':'INCOMPARABLE','Changes':[]}
    target=ip(left.get('IP'))
    if target is None or target!=ip(right.get('IP')) or left.get('Tool') not in ROUTE_TOOLS or left.get('Tool')!=right.get('Tool'):
        return {'Status':'INCOMPARABLE','Changes':[]}
    a={r['Hop']:r['IPs'] for r in hops(left)}; b={r['Hop']:r['IPs'] for r in hops(right)}
    common=[n for n in a.keys()&b.keys() if a[n] and b[n]]
    changes=[{'Hop':n,'Before':a[n],'After':b[n]} for n in sorted(common) if set(a[n])!=set(b[n])]
    return {'Status':'DIFFERENT' if changes else 'SAME_OBSERVED' if common else 'INCONCLUSIVE','Changes':changes,'ComparableHops':len(common),'UnobservedHops':sorted((a.keys()|b.keys())-set(common)),'Note':'Сравниваются только видимые IP переходов; балансировка и отсутствие ответа не доказывают сбой.'}
