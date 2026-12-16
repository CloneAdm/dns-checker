"""Группировка DNS-ответов: канонические адреса, явная неопределённость."""
from collections import defaultdict
import ipaddress

DETERMINATE={'OK','NXDOMAIN','NO_RECORDS'}
WIRE_TRANSPORTS={'UDP','TCP','DoH','DoT','DoQ','H3'}


def canonical_signature(q):
    if not isinstance(q,dict) or q.get('Type') not in ('A','AAAA') or not isinstance(q.get('Records'),dict):
        raise ValueError('Некорректная DNS-строка')
    status=q.get('Status')
    if not isinstance(status,str) or not status or len(status)>64 or not status.isprintable():
        raise ValueError('Некорректный статус DNS')
    if len(q['Records'])>4096 or any(not isinstance(ip,str) or '%' in ip for ip in q['Records']):
        raise ValueError('Некорректные DNS-адреса')
    values=[ipaddress.ip_address(ip) for ip in q['Records']]
    normalized={str(ip) for ip in values}
    if len(values)!=len(normalized) or any(ip.version!=(4 if q['Type']=='A' else 6) for ip in values) or bool(values)!=(status=='OK'):
        raise ValueError('Неоднозначные DNS-адреса')
    return status,tuple(sorted(normalized))


def resolver_identity(q):
    value=q.get('DNS')
    if value=='SYSTEM':address=value
    elif isinstance(value,str) and value and '%' not in value:address=str(ipaddress.ip_address(value))
    elif value in (None,'') and isinstance(q.get('Provider'),str) and 0<len(q['Provider'])<=256 and q['Provider'].isprintable():
        # Historical synthetic UI rows without an address remain displayable.
        address='provider:'+q['Provider']
    else:raise ValueError('Неизвестный резолвер')
    port=q.get('ResolverPort',53)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError('Некорректный порт DNS')
    return address,port


def text_transport(value):
    if not isinstance(value,str) or not value or len(value)>64 or not value.isprintable():
        raise ValueError('Некорректный транспорт DNS')
    return value


def cohort(kind,transport,entries):
    identities=defaultdict(set)
    for identity,sig in entries:identities[identity].add(sig)
    valid=[next(iter(values)) for values in identities.values() if len(values)==1 and None not in values]
    unknown=sum(None in values for values in identities.values())
    variants=len(set(valid))
    return {'Type':kind,'Transport':transport,'Resolvers':len(identities),'ComparableResolvers':len(valid),
            'AmbiguousResolvers':len(identities)-len(valid),'UnknownResolvers':unknown,'Variants':variants,
            'Status':'DIFFERENT' if len(valid)>=2 and variants>1 else 'SAME' if len(valid)>=2 else 'INCONCLUSIVE'}


def analyze(queries):
    """Counts observations, not votes. Duplicate conflicting resolver rows cannot vote."""
    from cancellation import checkpoint
    checkpoint()
    groups=defaultdict(list);unknown=defaultdict(int);invalid=defaultdict(int);observed=defaultdict(int)
    requested=defaultdict(list);actual=defaultdict(list);evidence_groups=defaultdict(list);unclassified=defaultdict(int);invalid_rows=0
    for q in queries:
        checkpoint()
        kind=q.get('Type') if isinstance(q,dict) else None
        if kind not in ('A','AAAA'):
            invalid_rows+=1;continue
        observed[kind]+=1
        try:
            identity=resolver_identity(q);transport=text_transport(q.get('Transport'))
        except (ValueError,TypeError,KeyError):
            invalid[kind]+=1;unknown[kind]+=1;continue
        try:
            sig=canonical_signature(q)
        except (ValueError,TypeError,KeyError):
            invalid[kind]+=1;sig=None
        if sig is None or sig[0] not in DETERMINATE:
            unknown[kind]+=1
            evidence=None
        else:
            status,ips=sig
            groups[(kind,status,ips)].append((q,identity))
            evidence=sig
        requested[(kind,transport)].append((identity,evidence))
        try:
            actual_transport=text_transport(q.get('ActualTransport'))
            if actual_transport!='Auto':actual[(kind,actual_transport)].append((identity,evidence))
        except ValueError:pass
        # Historical requested cohorts are retained for display. Decisions use
        # actual wire transport where present, or an explicitly requested
        # transport for legacy rows. Auto and SYSTEM are not independent votes.
        reported=q.get('ActualTransport')
        if identity[0]=='SYSTEM' or identity[0].startswith('provider:'):
            unclassified[kind]+=1
        elif reported is not None and reported!='':
            if isinstance(reported,str) and reported in WIRE_TRANSPORTS:
                evidence_groups[(kind,reported,'OBSERVED')].append((identity,evidence))
            else:unclassified[kind]+=1
        elif transport in WIRE_TRANSPORTS:
            evidence_groups[(kind,transport,'REQUESTED_ONLY')].append((identity,evidence))
        else:unclassified[kind]+=1
    rows=[];types=sorted(observed)
    for kind in types:
        matches=[(status,ips,entries) for (t,status,ips),entries in groups.items() if t==kind]
        total=sum(len(entries) for _,_,entries in matches)
        for status,ips,entries in sorted(matches,key=lambda x:(-len(x[2]),x[0],x[1])):
            rows.append(dict(Type=kind,Status=status,IPs=list(ips),Count=len(entries),
                             Resolvers=len({identity for q,identity in entries}),Share=round(100*len(entries)/total,1),
                             Members=[dict(Provider=q.get('Provider',''),DNS=q.get('DNS',''),Transport=q.get('Transport',''),TTL=q['Records']) for q,identity in entries]))
    counts={kind:sum(r['Type']==kind for r in rows) for kind in types}
    requested_rows=[cohort(kind,transport,entries) for (kind,transport),entries in sorted(requested.items())]
    actual_rows=[cohort(kind,transport,entries) for (kind,transport),entries in sorted(actual.items())]
    evidence_rows=[dict(cohort(kind,transport,entries),Evidence=provenance) for (kind,transport,provenance),entries in sorted(evidence_groups.items())]
    evidence_different=sorted({r['Type'] for r in evidence_rows if r['Status']=='DIFFERENT'})
    variants=sorted(kind for kind,n in counts.items() if n>1)
    reasons=[]
    if not evidence_rows:reasons.append('NO_COMPARABLE_COHORT')
    if unknown:reasons.append('UNKNOWN_ANSWERS')
    if invalid_rows:reasons.append('INVALID_ROWS')
    if unclassified:reasons.append('UNKNOWN_TRANSPORT_OR_RESOLVER')
    if any(r['ComparableResolvers']<2 for r in evidence_rows):reasons.append('INSUFFICIENT_RESOLVERS')
    if any(r['AmbiguousResolvers'] for r in evidence_rows):reasons.append('AMBIGUOUS_RESOLVERS')
    if variants and not evidence_different:reasons.append('UNATTRIBUTED_VARIANTS')
    comparison_status='DIFFERENT' if evidence_different else 'SAME' if not reasons else 'INCONCLUSIVE'
    checkpoint()
    return dict(ComparisonReasons=reasons,EvidenceCohorts=evidence_rows,Unclassified=dict(unclassified),EvidenceDivergentTypes=evidence_different,ComparisonStatus=comparison_status,Groups=rows,Counts=counts,Unknown=dict(unknown),Invalid=dict(invalid),InvalidRows=invalid_rows,Observed=dict(observed),
                DivergentTypes=variants,
                ComparedTypes=sorted({r['Type'] for r in requested_rows if r['ComparableResolvers']>=2}),
                CrossResolverDivergentTypes=sorted({r['Type'] for r in requested_rows if r['Status']=='DIFFERENT'}),
                RequestedCohorts=requested_rows,ActualCohorts=actual_rows,
                ActualCrossResolverDivergentTypes=sorted({r['Type'] for r in actual_rows if r['Status']=='DIFFERENT'}))
