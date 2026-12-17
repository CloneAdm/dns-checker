"""Ограниченный итеративный DNS Trace без рекурсивного bootstrap."""
import ipaddress
import math
import time
import dns.message
import dns.query
import dns.flags
import dns.name
import dns.rdatatype
import dns.rcode
import dns.rdataclass
from cancellation import checkpoint,Cancelled
from dns_response import matches

# Стабильные адреса корневых серверов; источник: https://www.iana.org/domains/root/servers
ROOTS=['198.41.0.4','170.247.170.2','192.33.4.12','199.7.91.13','192.203.230.10','192.5.5.241','192.112.36.4','198.97.190.53','192.36.148.17','192.58.128.30','193.0.14.129','199.7.83.42','202.12.27.33']

ROOTS6=['2001:503:ba3e::2:30','2801:1b8:10::b','2001:500:2::c','2001:500:2d::d','2001:500:a8::e','2001:500:2f::f','2001:500:12::d0d','2001:500:1::53','2001:7fe::53','2001:503:c27::2:30','2001:7fd::1','2001:500:9f::42','2001:dc3::35']

def trace(domain,kind='A',timeout=3,budget=45,max_queries=48,source=None,exchange=None):
    checkpoint()
    if any(type(x) not in (int,float) or not math.isfinite(x) or x<=0 for x in (timeout,budget)) or type(max_queries) is not int or not 1<=max_queries<=1000:
        raise ValueError('Некорректный бюджет DNS Trace')
    steps=[]; deadline=time.monotonic()+budget; active=set(); cache={}
    family=ipaddress.ip_address(source).version if source else None
    roots=ROOTS6 if family==6 else ROOTS if family==4 else ROOTS+ROOTS6
    def permitted(x):
        a=ipaddress.ip_address(x); return a.is_global and (family is None or a.version==family)
    def request(q,addr):
        checkpoint()
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('DNS Trace deadline exceeded')
        if exchange: return exchange(q,addr)
        r,_=dns.query.udp_with_fallback(q,addr,timeout=min(timeout,remaining),source=source)
        return r
    def walk(name,typ,depth=0):
        checkpoint()
        key=(name,typ)
        if key in cache: return cache[key]
        if key in active or depth>8: return 'LOOP',[]
        active.add(key)
        try:
            servers=roots[:]; zone=dns.name.root
            while servers and len(steps)<max_queries and time.monotonic()<deadline:
                delegated=False
                for address in servers:
                    checkpoint()
                    if len(steps)>=max_queries or time.monotonic()>=deadline: break
                    q=dns.message.make_query(name,typ); q.flags &= ~dns.flags.RD
                    row=dict(Name=str(name),Type=typ,Zone=str(zone),Server=address); steps.append(row)
                    try:
                        r=request(q,address)
                        checkpoint()
                        if time.monotonic()>=deadline:
                            row.update(Status='BUDGET_EXCEEDED');return 'BUDGET_EXCEEDED',[]
                        if not matches(q,r): raise ValueError('Несовпадение или неполный DNS-ответ')
                    except Cancelled:raise
                    except Exception as e: row.update(Status='ERROR',Error=str(e)[:200]); continue
                    rc=dns.rcode.to_text(r.rcode()); aa=bool(r.flags&dns.flags.AA); row.update(Status=rc,AA=aa)
                    if aa and rc=='NXDOMAIN': return 'NXDOMAIN',[]
                    if rc!='NOERROR': continue
                    if aa:
                        wanted=dns.rdatatype.from_text(typ)
                        answer=[rr for rr in r.answer if rr.name==name and rr.rdclass==dns.rdataclass.IN]
                        direct=[rr for rr in answer if rr.rdtype==wanted]
                        aliases=[rr for rr in answer if rr.rdtype==dns.rdatatype.CNAME]
                        if len(direct)>1 or len(aliases)>1 or any(len(rr)!=1 for rr in aliases) or wanted!=dns.rdatatype.CNAME and direct and aliases:
                            row.update(Status='ERROR',Error='Неоднозначная цепочка DNS');continue
                        records=[str(x) for rr in direct for x in rr]
                        if records: cache[key]=('OK',records); return cache[key]
                        if aliases:
                            alias=aliases[0][0].target;row['CNAME']=str(alias);return walk(alias,typ,depth+1)
                        if any(rr.rdtype==dns.rdatatype.SOA and rr.rdclass==dns.rdataclass.IN and name.is_subdomain(rr.name) and rr.name.is_subdomain(zone) for rr in r.authority): return 'NO_RECORDS',[]
                        continue
                    referrals=[rr for rr in r.authority if rr.rdtype==dns.rdatatype.NS and rr.rdclass==dns.rdataclass.IN and name.is_subdomain(rr.name) and rr.name.is_subdomain(zone) and rr.name!=zone]
                    if not referrals: continue
                    rr=max(referrals,key=lambda x:len(x.name.labels)); next_zone=rr.name; targets=[x.target for x in rr][:8]; new=[]
                    row.update(Delegation=str(next_zone),NS=[str(t) for t in targets])
                    for target in targets:
                        glue=[str(x.address) for a in r.additional if a.name==target and a.rdclass==dns.rdataclass.IN and target.is_subdomain(next_zone) and a.rdtype in (dns.rdatatype.A,dns.rdatatype.AAAA) for x in a if permitted(str(x.address))]
                        # Внешние NS разрешаются отдельной итерацией от корня.
                        if not glue:
                            for ns_type in (('AAAA',) if family==6 else ('A',) if family==4 else ('A','AAAA')):
                                _, found=walk(target,ns_type,depth+1); glue.extend(found)
                                if glue: break
                        new.extend(x for x in glue if permitted(x))
                    if new: zone=next_zone; servers=list(dict.fromkeys(new)); delegated=True; break
                if not delegated: return ('BUDGET_EXCEEDED' if len(steps)>=max_queries or time.monotonic()>=deadline else 'INCONCLUSIVE'),[]
            return 'BUDGET_EXCEEDED',[]
        finally: active.remove(key)
    status,records=walk(dns.name.from_text(domain.rstrip('.')+'.'),kind)
    checkpoint()
    return dict(Status=status,Records=records,Steps=steps,Note='Итеративный UDP/TCP транспорт IPv4/IPv6; DNSSEC локально не валидируется; результат не доказывает отсутствие подмены.')
