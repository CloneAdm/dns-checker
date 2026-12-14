"""Ограниченный итеративный DNS Trace без рекурсивного bootstrap."""
import ipaddress
import time
import dns.message
import dns.query
import dns.flags
import dns.name
import dns.rdatatype
import dns.rcode

# Стабильные адреса корневых серверов; источник: https://www.iana.org/domains/root/servers
ROOTS=['198.41.0.4','170.247.170.2','192.33.4.12','199.7.91.13','192.203.230.10','192.5.5.241','192.112.36.4','198.97.190.53','192.36.148.17','192.58.128.30','193.0.14.129','199.7.83.42','202.12.27.33']

ROOTS6=['2001:503:ba3e::2:30','2801:1b8:10::b','2001:500:2::c','2001:500:2d::d','2001:500:a8::e','2001:500:2f::f','2001:500:12::d0d','2001:500:1::53','2001:7fe::53','2001:503:c27::2:30','2001:7fd::1','2001:500:9f::42','2001:dc3::35']

def trace(domain,kind='A',timeout=3,budget=45,max_queries=48,source=None,exchange=None):
    steps=[]; deadline=time.monotonic()+budget; active=set(); cache={}
    family=ipaddress.ip_address(source).version if source else None
    roots=ROOTS6 if family==6 else ROOTS if family==4 else ROOTS+ROOTS6
    def permitted(x):
        a=ipaddress.ip_address(x); return a.is_global and (family is None or a.version==family)
    def request(q,addr):
        if exchange: return exchange(q,addr)
        r,_=dns.query.udp_with_fallback(q,addr,timeout=min(timeout,max(.01,deadline-time.monotonic())),source=source)
        return r
    def walk(name,typ,depth=0):
        key=(name,typ)
        if key in cache: return cache[key]
        if key in active or depth>8: return 'LOOP',[]
        active.add(key)
        try:
            servers=roots[:]; zone=dns.name.root
            while servers and len(steps)<max_queries and time.monotonic()<deadline:
                delegated=False
                for address in servers:
                    if len(steps)>=max_queries or time.monotonic()>=deadline: break
                    q=dns.message.make_query(name,typ); q.flags &= ~dns.flags.RD
                    row=dict(Name=str(name),Type=typ,Zone=str(zone),Server=address); steps.append(row)
                    try:
                        r=request(q,address)
                        if not q.is_response(r): raise ValueError('Несовпадение запроса и ответа')
                    except Exception as e: row.update(Status='ERROR',Error=str(e)[:200]); continue
                    rc=dns.rcode.to_text(r.rcode()); aa=bool(r.flags&dns.flags.AA); row.update(Status=rc,AA=aa)
                    if aa and rc=='NXDOMAIN': return 'NXDOMAIN',[]
                    if rc!='NOERROR': continue
                    if aa:
                        records=[str(x) for rr in r.answer if rr.name==name and rr.rdtype==dns.rdatatype.from_text(typ) for x in rr]
                        if records: cache[key]=('OK',records); return cache[key]
                        alias=next((x.target for rr in r.answer if rr.name==name and rr.rdtype==dns.rdatatype.CNAME for x in rr),None)
                        if alias: row['CNAME']=str(alias); return walk(alias,typ,depth+1)
                        if any(rr.rdtype==dns.rdatatype.SOA for rr in r.authority): return 'NO_RECORDS',[]
                        continue
                    referrals=[rr for rr in r.authority if rr.rdtype==dns.rdatatype.NS and name.is_subdomain(rr.name) and rr.name.is_subdomain(zone) and rr.name!=zone]
                    if not referrals: continue
                    rr=max(referrals,key=lambda x:len(x.name.labels)); next_zone=rr.name; targets=[x.target for x in rr][:8]; new=[]
                    row.update(Delegation=str(next_zone),NS=[str(t) for t in targets])
                    for target in targets:
                        glue=[str(x.address) for a in r.additional if a.name==target and target.is_subdomain(next_zone) and a.rdtype in (dns.rdatatype.A,dns.rdatatype.AAAA) for x in a if permitted(str(x.address))]
                        # Внешние NS разрешаются отдельной итерацией от корня.
                        if not glue:
                            for ns_type in (('AAAA',) if family==6 else ('A',) if family==4 else ('A','AAAA')):
                                _, found=walk(target,ns_type,depth+1); glue.extend(found)
                                if glue: break
                        new.extend(x for x in glue if permitted(x))
                    if new: zone=next_zone; servers=list(dict.fromkeys(new)); delegated=True; break
                if not delegated: return 'INCONCLUSIVE',[]
            return 'BUDGET_EXCEEDED',[]
        finally: active.remove(key)
    status,records=walk(dns.name.from_text(domain.rstrip('.')+'.'),kind)
    return dict(Status=status,Records=records,Steps=steps,Note='Итеративный UDP/TCP транспорт IPv4/IPv6; DNSSEC локально не валидируется; результат не доказывает отсутствие подмены.')
