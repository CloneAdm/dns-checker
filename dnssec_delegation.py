"""Диагностика отсутствия DS у явно указанного делегирования (RFC 5155 §8.9)."""
import base64
import dns.dnssec
import dns.flags
import dns.rdatatype as rd
from dnssec_negative import has_type


def proofs(response,name,zone):
    if name==zone or not name.is_subdomain(zone) or response.rcode()!=0 or response.flags & dns.flags.TC or response.answer:
        raise ValueError('Нужен отрицательный DS от указанной родительской зоны')
    rows=[r for r in response.authority if r.rdclass==1 and r.rdtype in (rd.NSEC,rd.NSEC3)]
    if not 1<=len(rows)<=32 or any(len(rr)!=1 for rr in rows) or len({(r.name,r.rdtype) for r in rows})!=len(rows):raise ValueError('Неоднозначные доказательства DS')
    matched=[]
    for rr in rows:
        if len(rr)!=1:continue
        r=rr[0]
        sigs=[s for s in response.authority if s.name==rr.name and s.rdclass==1 and s.rdtype==rd.RRSIG and s.covers==rr.rdtype]
        if len(sigs)!=1 or not any(s.signer==zone for s in sigs[0]):continue
        if rr.rdtype==rd.NSEC:
            if rr.name!=name or not r.next.is_subdomain(zone):continue
        else:
            if rr.name.parent()!=zone or r.algorithm!=1 or r.flags not in (0,1) or r.iterations>150 or len(r.next)!=20:continue
            if rr.name.labels[0].decode('ascii').upper()!=dns.dnssec.nsec3_hash(name,r.salt,r.iterations,r.algorithm).upper():continue
        if not has_type(r,rd.NS) or any(has_type(r,k) for k in (rd.DS,rd.SOA,rd.CNAME,rd.DNAME)):
            raise ValueError('Противоречивое точное доказательство DS')
        matched.append((rr,sigs[0]))
    if matched:return matched,'INSECURE_DELEGATION'
    raise ValueError('Нет точного доказательства отсутствия DS')


def optout_proofs(response,name,zone):
    """Покрывающий opt-out не аутентифицирует существование делегирования."""
    if name==zone or not name.is_subdomain(zone) or response.rcode()!=0 or response.flags & dns.flags.TC or response.answer:
        raise ValueError('Нужен полный отрицательный DS')
    rrsets=[r for r in response.authority if r.rdclass==1 and r.rdtype in (rd.NSEC,rd.NSEC3)]
    if not 1<=len(rrsets)<=32 or any(len(rr)!=1 for rr in rrsets) or len({(r.name,r.rdtype) for r in rrsets})!=len(rrsets):raise ValueError('Неоднозначное доказательство')
    if any(r.rdtype==rd.NSEC and r.name==name for r in rrsets):raise ValueError('Точный NSEC исключает покрывающий opt-out')
    groups={}
    for rr in rrsets:
        if rr.rdtype!=rd.NSEC3 or rr.name.parent()!=zone:continue
        if len(rr)!=1:raise ValueError('Неоднозначный NSEC3 RRset')
        r=rr[0]
        if r.algorithm!=1 or r.flags not in (0,1) or r.iterations>150 or len(r.next)!=20:continue
        a=rr.name.labels[0].decode('ascii').upper();b=base64.b32hexencode(r.next).decode('ascii').rstrip('=')
        if len(a)!=32 or any(c not in '0123456789ABCDEFGHIJKLMNOPQRSTUV' for c in a):continue
        if a==dns.dnssec.nsec3_hash(name,r.salt,r.iterations,r.algorithm).upper():raise ValueError('Точный NSEC3 исключает покрывающий opt-out')
        sigs=[s for s in response.authority if s.name==rr.name and s.rdclass==1 and s.rdtype==rd.RRSIG and s.covers==rd.NSEC3]
        if len(sigs)!=1 or not any(s.signer==zone for s in sigs[0]):continue
        groups.setdefault((r.salt,r.iterations,r.algorithm),[]).append((a,b,rr,sigs[0]))
    for params,rows in groups.items():
        h=lambda n:dns.dnssec.nsec3_hash(n,*params).upper()
        if any(a==h(name) or b==h(name) for a,b,_,_ in rows):continue
        ce=name.parent();nc=name
        while ce.is_subdomain(zone):
            exact=[r for r in rows if r[0]==h(ce)]
            if exact:break
            if ce==zone:break
            nc=ce;ce=ce.parent()
        if not exact or len(exact)!=1:continue
        ancestor=exact[0][2][0]
        if has_type(ancestor,rd.DNAME) or has_type(ancestor,rd.CNAME) or has_type(ancestor,rd.NS) and not has_type(ancestor,rd.SOA):continue
        digest=h(nc)
        if any(a==digest or b==digest for a,b,_,_ in rows):continue
        covering=[r for r in rows if (r[0]<digest<r[1] if r[0]<r[1] else digest>r[0] or digest<r[1])]
        if len(covering)!=1 or covering[0][2][0].flags!=1:continue
        pair=[(exact[0][2],exact[0][3])]
        if covering[0][2].name!=exact[0][2].name:pair.append((covering[0][2],covering[0][3]))
        return pair,'OPTOUT_POSSIBLE'
    raise ValueError('Нет подходящего доказательства opt-out')
