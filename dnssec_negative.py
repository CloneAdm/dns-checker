"""Консервативная проверка точного NODATA (NSEC и NSEC3, включая точный opt-out).

Не доказывает NXDOMAIN, wildcard или отсутствие DS в точке делегирования.
"""
import dns.dnssec
import dns.flags
import dns.rcode
import dns.rdatatype as rd
import dns.rdataclass


class AmbiguousProof(ValueError):
    """Противоречие не допускает перехода к другому виду доказательства."""


def has_type(record,kind):
    window,offset=divmod(int(kind),256);byte,bit=divmod(offset,8)
    return any(w==window and byte<len(bitmap) and bitmap[byte] & (128>>bit) for w,bitmap in record.windows)


def exact_proof(response,name,kind):
    if response.rcode()!=dns.rcode.NOERROR or response.flags & dns.flags.TC or response.answer:
        raise ValueError('Нужен полный NOERROR без положительных ответов')
    if kind not in (rd.A,rd.AAAA,rd.MX,rd.TXT,rd.CAA,rd.HTTPS,rd.SVCB,rd.SRV,rd.PTR):
        raise ValueError('Этот тип не поддерживается для отрицательной проверки')
    candidates=[rr for rr in response.authority if rr.rdclass==dns.rdataclass.IN and rr.rdtype in (rd.NSEC,rd.NSEC3)]
    if len(candidates)>32 or any(len(rr)!=1 for rr in candidates):raise AmbiguousProof('Слишком много или неоднозначные отрицательные доказательства')
    if b'*' in name.labels:raise ValueError('Wildcard требует отдельной проверки')
    if len({(rr.name,rr.rdtype) for rr in candidates})!=len(candidates):raise AmbiguousProof('Неоднозначные отрицательные доказательства')
    matched=[]
    for rr in candidates:
        if rr.rdclass!=dns.rdataclass.IN or rr.rdtype not in (rd.NSEC,rd.NSEC3) or len(rr)!=1:continue
        record=rr[0]
        signatures=[r for r in response.authority if r.name==rr.name and r.rdclass==rr.rdclass and r.rdtype==rd.RRSIG and r.covers==rr.rdtype]
        if len(signatures)!=1:continue
        zones={s.signer for s in signatures[0] if name.is_subdomain(s.signer)}
        if len(zones)!=1:continue
        zone=next(iter(zones))
        if rr.rdtype==rd.NSEC:
            if rr.name!=name or not record.next.is_subdomain(zone):continue
        else:
            if record.algorithm!=1 or record.flags not in (0,1) or record.iterations>150 or len(record.next)!=20 or rr.name.parent()!=zone:continue
            digest=dns.dnssec.nsec3_hash(name,record.salt,record.iterations,record.algorithm)
            if rr.name.labels[0].decode('ascii').upper()!=digest.upper():continue
        # Делегирование и CNAME/DNAME требуют отдельного доказательства.
        if any(has_type(record,k) for k in (kind,rd.CNAME,rd.DNAME)) or has_type(record,rd.NS) and not has_type(record,rd.SOA):
            raise AmbiguousProof('Противоречивое точное NODATA')
        matched.append((rr,signatures[0],zone))
    if len(matched)==1:return matched[0]
    if matched:raise AmbiguousProof('Несколько точных NODATA')
    raise ValueError('Нет однозначного точного отрицательного доказательства')


def nx_proofs(response,name,kind):
    """Консервативный NXDOMAIN: явный closest encloser, next closer и wildcard.

    Для NSEC требуем точную запись предка, для NSEC3 — один набор параметров,
    без opt-out. Неполные или неоднозначные доказательства не принимаются.
    """
    import base64
    import dns.name
    if kind not in (rd.A,rd.AAAA,rd.MX,rd.TXT,rd.CAA,rd.HTTPS,rd.SVCB,rd.SRV,rd.PTR) or b'*' in name.labels:
        raise ValueError('Тип или wildcard-имя не поддерживается для NXDOMAIN')
    if response.rcode()!=dns.rcode.NXDOMAIN or response.flags & dns.flags.TC or response.answer:
        raise ValueError('Нужен полный NXDOMAIN без CNAME')
    candidates=[r for r in response.authority if r.rdclass==1 and r.rdtype in (rd.NSEC,rd.NSEC3)]
    if len(candidates)>32 or len({(r.name,r.rdtype) for r in candidates})!=len(candidates):raise ValueError('Неоднозначные отрицательные доказательства')
    groups={}
    for rr in candidates:
        if rr.rdclass!=1 or rr.rdtype not in (rd.NSEC,rd.NSEC3) or len(rr)!=1:continue
        sigs=[s for s in response.authority if s.name==rr.name and s.rdclass==rr.rdclass and s.rdtype==rd.RRSIG and s.covers==rr.rdtype]
        if len(sigs)!=1:continue
        zones={s.signer for s in sigs[0] if name.is_subdomain(s.signer) and rr.name.is_subdomain(s.signer)}
        if len(zones)!=1:continue
        zone=next(iter(zones));r=rr[0]
        if rr.rdtype==rd.NSEC:
            if not r.next.is_subdomain(zone):continue
            key=(zone,rd.NSEC,None);owner=rr.name;end=r.next
        else:
            if r.algorithm!=1 or r.flags!=0 or r.iterations>150 or rr.name.parent()!=zone:continue
            key=(zone,rd.NSEC3,(r.salt,r.iterations,r.algorithm));owner=rr.name.labels[0].decode('ascii').upper();end=base64.b32hexencode(r.next).decode('ascii').rstrip('=')
            if len(owner)!=32 or len(end)!=32 or any(c not in '0123456789ABCDEFGHIJKLMNOPQRSTUV' for c in owner+end):continue
        groups.setdefault(key,[]).append((owner,end,rr,sigs[0]))
        if sum(map(len,groups.values()))>32:raise ValueError('Слишком много отрицательных доказательств')
    def covers(start,end,value):
        return start<value<end if start<end else value>start or value<end
    for (zone,proof,params),rows in groups.items():
        if name==zone:continue
        def hashed(n):return dns.dnssec.nsec3_hash(n,*params).upper() if params else n
        if len({a for a,_,_,_ in rows})!=len(rows):continue
        if any(a==hashed(name) or b==hashed(name) for a,b,_,_ in rows):continue
        if proof==rd.NSEC and any(a.is_subdomain(name) or b.is_subdomain(name) for a,b,_,_ in rows):continue
        ce=name.parent();next_closer=name
        while ce.is_subdomain(zone):
            match=[row for row in rows if row[0]==hashed(ce)]
            if match:break
            if ce==zone:break
            next_closer=ce;ce=ce.parent()
        if not match or len(match)!=1:continue
        ancestor=match[0];ar=ancestor[2][0]
        if has_type(ar,rd.DNAME) or has_type(ar,rd.CNAME) or has_type(ar,rd.NS) and not has_type(ar,rd.SOA):continue
        wildcard=dns.name.Name((b'*',)+ce.labels)
        def covering(n):
            h=hashed(n)
            # При NSEC следующий владелец ниже искомого имени означает empty non-terminal.
            if any(a==h or b==h for a,b,_,_ in rows):return None
            if proof==rd.NSEC and any(a.is_subdomain(n) or b.is_subdomain(n) for a,b,_,_ in rows):return None
            for a,b,rr,sig in rows:
                if not covers(a,b,h):continue
                if proof==rd.NSEC:
                    if b.is_subdomain(n):continue
                    if n.is_subdomain(a) and (has_type(rr[0],rd.DNAME) or has_type(rr[0],rd.NS) and not has_type(rr[0],rd.SOA)):continue
                return rr,sig
            return None
        one=covering(next_closer);two=covering(wildcard)
        if not one or not two:continue
        selected=[(ancestor[2],ancestor[3]),one,two];unique=[]
        for rr,sig in selected:
            if not any(old.name==rr.name for old,_ in unique):unique.append((rr,sig))
        return unique,zone,rd.to_text(proof),ce.to_text()
    raise ValueError('Нет полного подтверждения NXDOMAIN без opt-out')
