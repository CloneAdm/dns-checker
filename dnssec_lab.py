"""Проверка положительной записи относительно независимо полученного DS зоны."""
import dns.dnssec
import dns.name
import dns.rdata
import dns.rdatatype
import dns.rdataclass
import dns.rrset
import dns.message
import dns.flags
from cancellation import checkpoint,Cancelled
from dns_response import matches


def get_set(response,name,kind,covers=None):
    matches=[rr for rr in response.answer if rr.name==name and rr.rdtype==kind and rr.rdclass==dns.rdataclass.IN and (covers is None or rr.covers==covers)]
    if len(matches)!=1 or not matches[0]:raise ValueError('Нет однозначного непустого RRset или RRSIG в ответе')
    return matches[0]


def validate(zone,ds_text,name,kind,key_response,answer_response):
    """Не доверяем AD, DNSKEY из сети или DS из того же ответа без проверки."""
    checkpoint()
    zone=dns.name.from_text(zone); name=dns.name.from_text(name); kind=dns.rdatatype.from_text(kind)
    if not name.is_subdomain(zone):raise ValueError('Имя должно входить в заданную зону')
    ds=dns.rdata.from_text('IN','DS',ds_text)
    if ds.digest_type not in (2,4):raise ValueError('Поддерживаются DS SHA-256 и SHA-384')
    if not dns.dnssec._have_pyca:return {'Status':'UNSUPPORTED','Note':'Требуется cryptography: uv sync --extra dnssec'}
    try:
        for response,owner,typ in ((key_response,zone,dns.rdatatype.DNSKEY),(answer_response,name,kind)):
            if response.rcode()!=0 or response.flags & dns.flags.TC or not response.flags & dns.flags.QR or response.opcode()!=0 or len(response.question)!=1:raise ValueError('Нет полного положительного ответа')
            question=response.question[0]
            if question.name!=owner or question.rdtype!=typ or question.rdclass!=dns.rdataclass.IN:raise ValueError('Вопрос DNSSEC не соответствует запросу')
        keys=get_set(key_response,zone,dns.rdatatype.DNSKEY)
        sig=get_set(key_response,zone,dns.rdatatype.RRSIG,dns.rdatatype.DNSKEY)
        trusted=dns.rrset.RRset(zone,dns.rdataclass.IN,dns.rdatatype.DNSKEY)
        for key in keys:
            checkpoint()
            if dns.dnssec.make_ds(zone,key,ds.digest_type,validating=True)==ds:trusted.add(key,keys.ttl)
        if not trusted: return {'Status':'DS_MISMATCH','Note':'Ни один DNSKEY не совпал с доверенным DS'}
        checkpoint()
        dns.dnssec.validate(keys,sig,{zone:trusted})
        checkpoint()
        rr=get_set(answer_response,name,kind);rsig=get_set(answer_response,name,dns.rdatatype.RRSIG,kind)
        if kind!=dns.rdatatype.CNAME and any(r.name==name and r.rdclass==dns.rdataclass.IN and r.rdtype==dns.rdatatype.CNAME for r in answer_response.answer):raise ValueError('Конфликт CNAME и конечной записи')
        exact=dns.rrset.RRset(rr.name,rr.rdclass,dns.rdatatype.RRSIG,rr.rdtype)
        for item in rsig:
            if item.signer==zone and item.labels==len(rr.name.labels)-1:exact.add(item,rsig.ttl)
        if not exact:raise ValueError('Wildcard требует дополнительного отрицательного доказательства')
        dns.dnssec.validate(rr,exact,{zone:keys})
        checkpoint()
        return {'Status':'VALID','Name':name.to_text(),'Zone':zone.to_text(),'Records':[x.to_text() for x in rr], 'Note':'Подпись RRset проверена относительно предоставленного DS. Цепочка от корня, CNAME и NSEC/NSEC3 не проверяются.'}
    except Cancelled:raise
    except dns.dnssec.ValidationFailure as exc:return {'Status':'INVALID_SIGNATURE','Error':str(exc)[:300]}
    except Exception as exc:return {'Status':'INCONCLUSIVE','Error':type(exc).__name__+': '+str(exc)[:300]}


def probe(cfg,engine,zone,ds,name,kind,resolver,transport):
    checkpoint()
    zone=dns.name.from_text(zone).to_text();name=dns.name.from_text(name).to_text()
    if not dns.name.from_text(name).is_subdomain(dns.name.from_text(zone)):raise ValueError('Имя вне зоны')
    from network_lab import record_types
    kinds=record_types(kind)
    if len(kinds)!=1:raise ValueError("Выберите один тип DNS-записи")
    kind=kinds[0]
    if resolver!='SYSTEM':resolver=engine.ip(resolver)
    entry=next((r for r in cfg['Resolvers'] if r['DNS']==resolver),{'DNS':resolver,'Name':resolver,'Group':'Custom'})
    if transport in ('DoH','DoT') and not entry.get(transport):raise ValueError('Нет защищённого endpoint в каталоге')
    def request(owner,k):
        q=dns.message.make_query(owner,k,want_dnssec=True);q.flags|=dns.flags.CD
        r,_,_=engine.exchange(engine.load_dns(),q,entry,transport,cfg['DnsTimeoutSeconds'],cfg)
        checkpoint()
        if not matches(q,r):raise ValueError('Ответ не соответствует запросу')
        return r
    try:return validate(zone,ds,name,kind,request(zone,'DNSKEY'),request(name,kind))
    except Cancelled:raise
    except Exception as exc:return {'Status':'INCONCLUSIVE','Error':type(exc).__name__+': '+str(exc)[:300]}
