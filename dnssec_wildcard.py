"""Консервативные положительные wildcard-доказательства, без opt-out."""
import dns.name
import dns.rdatatype as rd
import dns.dnssec
from dnssec_negative import has_type


def proofs(response,owner,signature,zone):
    # RRSIG Labels исключает корневую метку и исходную звёздочку.
    labels=signature.labels
    if labels>=len(owner.labels)-1 or labels<len(zone.labels)-1:raise ValueError('Некорректные метки wildcard')
    ce=dns.name.Name(owner.labels[-(labels+1):]);next_closer=dns.name.Name(owner.labels[-(labels+2):])
    return proofs_for_ce(response,owner,ce,zone)


def proofs_for_ce(response,owner,ce,zone,required=None):
    if not owner.is_subdomain(ce) or owner==ce or not ce.is_subdomain(zone):raise ValueError('Wildcard вне зоны')
    next_closer=dns.name.Name(owner.labels[-(len(ce.labels)+1):])
    rows=[rr for rr in response.authority if rr.rdclass==1 and rr.rdtype in (rd.NSEC,rd.NSEC3)]
    if len(rows)>32 or len({(rr.name,rr.rdtype) for rr in rows})!=len(rows):raise ValueError('Неоднозначное wildcard-доказательство')
    # Точное существование next closer не может быть обойдено другой группой NSEC3.
    for rr in rows:
        if len(rr)!=1:raise ValueError('Неоднозначный wildcard RRset')
        if rr.rdtype==rd.NSEC and rr.name.is_subdomain(zone) and rr.name.is_subdomain(next_closer):raise ValueError('Точный NSEC противоречит wildcard')
        if rr.rdtype==rd.NSEC3 and rr.name.parent()==zone:
            record=rr[0]
            if record.algorithm==1 and record.flags in (0,1) and record.iterations<=150 and len(record.next)==20:
                if rr.name.labels[0].decode('ascii').upper()==dns.dnssec.nsec3_hash(next_closer,record.salt,record.iterations,record.algorithm).upper():raise ValueError('Точный NSEC3 противоречит wildcard')
    def pair(rr):
        sig=[s for s in response.authority if s.name==rr.name and s.rdclass==1 and s.rdtype==rd.RRSIG and s.covers==rr.rdtype]
        if len(rr)!=1 or len(sig)!=1 or not any(s.signer==zone for s in sig[0]):raise ValueError('Нет однозначной подписи доказательства')
        return rr,sig[0]
    def safe(rr):return not (has_type(rr[0],rd.DNAME) or has_type(rr[0],rd.CNAME) or has_type(rr[0],rd.NS) and not has_type(rr[0],rd.SOA))
    def covers(a,b,n):return a<n<b if a<b else n>a or n<b
    nsecs=[rr for rr in rows if rr.rdtype==rd.NSEC and rr.name.is_subdomain(zone) and len(rr)==1 and rr[0].next.is_subdomain(zone)]
    # Дополнительно требуем явный closest encloser. Отсекаем empty non-terminal.
    exact=[rr for rr in nsecs if rr.name==ce and safe(rr)]
    if required in (None,rd.NSEC) and len(exact)==1 and not any(rr.name.is_subdomain(next_closer) or rr[0].next.is_subdomain(next_closer) for rr in nsecs):
        for rr in nsecs:
            if covers(rr.name,rr[0].next,next_closer) and not (next_closer.is_subdomain(rr.name) and not safe(rr)):
                return [pair(exact[0]),pair(rr)],'NSEC'
    import base64
    groups={}
    for rr in rows:
        if rr.rdtype!=rd.NSEC3 or rr.name.parent()!=zone or len(rr)!=1:continue
        r=rr[0]
        if r.algorithm!=1 or r.flags!=0 or r.iterations>150 or len(r.next)!=20:continue
        a=rr.name.labels[0].decode('ascii').upper();b=base64.b32hexencode(r.next).decode('ascii').rstrip('=')
        if len(a)!=32 or any(c not in '0123456789ABCDEFGHIJKLMNOPQRSTUV' for c in a+b):continue
        groups.setdefault((r.salt,r.iterations,r.algorithm),[]).append((a,b,rr))
    for params,records in groups.items():
        if required is not None and required!=params:continue
        h=lambda n:dns.dnssec.nsec3_hash(n,*params).upper()
        ancestor=[rr for a,b,rr in records if a==h(ce) and safe(rr)]
        nc=h(next_closer)
        if len(ancestor)!=1 or any(a==nc or b==nc for a,b,rr in records):continue
        for a,b,rr in records:
            if covers(a,b,nc):return [pair(ancestor[0]),pair(rr)],'NSEC3'
    raise ValueError('Нет полного wildcard-доказательства без opt-out')


def nodata(response,name,kind):
    """Отсутствие типа в существующем wildcard и отсутствие next closer."""
    import dns.flags,dns.rcode
    if response.rcode()!=dns.rcode.NOERROR or response.answer or response.flags & dns.flags.TC or b'*' in name.labels or kind not in (rd.A,rd.AAAA,rd.MX,rd.TXT,rd.CAA,rd.HTTPS,rd.SVCB,rd.SRV,rd.PTR):raise ValueError('Не поддерживаемый wildcard NODATA')
    rows=[r for r in response.authority if r.rdclass==1 and r.rdtype in (rd.NSEC,rd.NSEC3)]
    if len(rows)>32 or len({(r.name,r.rdtype) for r in rows})!=len(rows):raise ValueError('Неоднозначные доказательства')
    # Для каждой возможной wildcard-записи ищем точный подписанный NSEC/NSEC3.
    for rr in rows:
        if len(rr)!=1:continue
        record=rr[0]
        if any(has_type(record,k) for k in (kind,rd.CNAME,rd.DNAME,rd.NS)):continue
        sig=[s for s in response.authority if s.name==rr.name and s.rdclass==1 and s.rdtype==rd.RRSIG and s.covers==rr.rdtype]
        if len(sig)!=1:continue
        zones={s.signer for s in sig[0] if name.is_subdomain(s.signer) and rr.name.is_subdomain(s.signer)}
        if len(zones)!=1:continue
        zone=zones.pop();ce=name.parent()
        while ce.is_subdomain(zone):
            wild=dns.name.Name((b'*',)+ce.labels)
            required=rd.NSEC
            if rr.rdtype==rd.NSEC:
                match=rr.name==wild and record.next.is_subdomain(zone)
            else:
                required=(record.salt,record.iterations,record.algorithm)
                match=rr.name.parent()==zone and record.algorithm==1 and record.flags==0 and record.iterations<=150 and len(record.next)==20 and rr.name.labels[0].decode('ascii').upper()==dns.dnssec.nsec3_hash(wild,*required).upper()
            if match:
                try:
                    pairs,mechanism=proofs_for_ce(response,name,ce,zone,required)
                    return [(rr,sig[0])]+pairs,zone,mechanism,ce.to_text()
                except ValueError:pass
            if ce==zone:break
            ce=ce.parent()
    raise ValueError('Нет полного wildcard NODATA без opt-out')
