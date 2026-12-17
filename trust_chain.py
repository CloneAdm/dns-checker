"""DNSSEC-цепочка от явно доверенного корневого DS; положительные и ограниченные отрицательные доказательства."""
import time
import dns.dnssec
import dns.name
import dns.flags
import dns.rrset
import dns.message
import dns.rdata
import dns.rdatatype as rd
from dnssec_lab import get_set
from cancellation import checkpoint,Cancelled
from itertools import islice


def signed(response, name, kind):
    if response.rcode() or response.flags & dns.flags.TC:
        raise ValueError('Нет полного положительного ответа')
    rr=get_set(response,name,kind);sig=get_set(response,name,rd.RRSIG,kind)
    if not rr or not sig or kind in (rd.CNAME,rd.DNAME) and len(rr)!=1:raise ValueError('Пустой или неоднозначный подписанный RRset')
    return rr,sig


def chain(request, name, kind, anchors, stop=None, negative=False, parent=None):
    """Определяем подписывающие зоны по RRSIG, каждый DS проверяем ключами родителя."""
    def check_stop():
        checkpoint()
        if stop is not None and stop.is_set():raise Cancelled('Проверка остановлена')
    check_stop()
    name=dns.name.from_text(name); kind=rd.from_text(kind)
    if isinstance(anchors,(str,bytes)):raise ValueError('Нужен список доверенных DS')
    limited=list(islice(anchors,9))
    if not 1<=len(limited)<=8:raise ValueError('Нужен 1–8 доверенных корневых DS')
    anchors=[]
    for value in limited:
        check_stop()
        anchors.append(dns.rdata.from_text('IN','DS',value))
    if not dns.dnssec._have_pyca: return {'Status':'UNSUPPORTED','Steps':[]}
    from cancellation import current as current_stop
    if stop is None:stop=current_stop.get()
    steps=[]; cached={}; count=0
    def response_for(owner,k):
        nonlocal count
        check_stop()
        count+=1
        if count>40: raise ValueError('Лимит запросов цепочки')
        response=request(owner,k)
        check_stop()
        if not response.flags & dns.flags.QR or response.flags & dns.flags.TC or response.opcode()!=0 or len(response.question)!=1:
            raise ValueError('Некорректный DNS-ответ цепочки')
        q=response.question[0]
        if q.name!=owner or q.rdtype!=k or q.rdclass!=1:raise ValueError('Вопрос DNS не соответствует цепочке')
        return response
    def fetch(owner,k):
        return signed(response_for(owner,k),owner,k)
    def verify(rr,sigs,zone,keys):
        check_stop()
        selected=dns.rrset.RRset(rr.name,rr.rdclass,rd.RRSIG,rr.rdtype)
        for sig in sigs:
            # Без доказательства closest-encloser не принимаем расширенную wildcard-подпись.
            if sig.signer==zone and sig.labels==len(rr.name.labels)-1-int(rr.name.is_wild()): selected.add(sig,sigs.ttl)
        if not selected: raise ValueError('Нет подписи ожидаемой зоны')
        dns.dnssec.validate(rr,selected,{zone:keys})
        check_stop()
    def verify_answer(rr,sigs,zone,keys,response):
        # Сначала точные подписи; wildcard допускается только с доказательством.
        if any(sig.signer==zone and sig.labels==len(rr.name.labels)-1 for sig in sigs):
            verify(rr,sigs,zone,keys);return
        if rr.rdtype not in (rd.A,rd.AAAA,rd.MX,rd.TXT,rd.CAA,rd.HTTPS,rd.SVCB,rd.SRV,rd.PTR,rd.CNAME):raise ValueError('Wildcard этого типа не поддерживается')
        from dnssec_wildcard import proofs
        for sig in sigs:
            if sig.signer!=zone:continue
            try:
                pairs,mechanism=proofs(response,rr.name,sig,zone)
                for proof,psig in pairs:verify(proof,psig,zone,keys)
                selected=dns.rrset.from_rdata(rr.name,sigs.ttl,sig)
                dns.dnssec.validate(rr,selected,{zone:keys})
                check_stop()
                steps.append({'Zone':zone.to_text(),'Status':'VALID_WILDCARD','Proof':mechanism});return
            except (ValueError,dns.dnssec.ValidationFailure):continue
        raise ValueError('Wildcard требует полного подписанного доказательства')
    def signer(sigs,owner,strict=False):
        zones={s.signer for s in sigs if owner.is_subdomain(s.signer) and (not strict or owner!=s.signer)}
        if len(zones)!=1: raise ValueError('Неоднозначная подписывающая зона')
        return zones.pop()
    def keys(zone,depth=0):
        check_stop()
        if zone in cached:return cached[zone]
        if depth>16:raise ValueError('Лимит глубины')
        if zone==dns.name.root: ds=anchors
        else:
            ds,sig=fetch(zone,rd.DS); parent=signer(sig,zone,True)
            verify(ds,sig,parent,keys(parent,depth+1))
        rr,sig=fetch(zone,rd.DNSKEY)
        trusted=dns.rrset.RRset(zone,rr.rdclass,rd.DNSKEY)
        for key in rr:
            check_stop()
            for digest in ds:
                if digest.digest_type not in (2,4):continue
                try: matches=dns.dnssec.make_ds(zone,key,digest.digest_type,validating=True)==digest
                except (dns.dnssec.DeniedByPolicy,dns.dnssec.UnsupportedAlgorithm):continue
                if matches:trusted.add(key,rr.ttl)
        if not trusted: raise dns.dnssec.ValidationFailure('Нет DNSKEY, соответствующего доверенному DS')
        verify(rr,sig,zone,trusted); cached[zone]=rr
        steps.append({'Zone':zone.to_text(),'Status':'VALID','Keys':len(rr)})
        return rr
    try:
        if parent is not None:
            if kind!=rd.DS or not negative:raise ValueError('Диагностика делегирования требует DS и negative')
            zone=dns.name.from_text(parent)
            from dnssec_delegation import proofs,optout_proofs
            response=response_for(name,kind)
            try:pairs,status=proofs(response,name,zone)
            except ValueError:pairs,status=optout_proofs(response,name,zone)
            for rr,sig in pairs:verify(rr,sig,zone,keys(zone))
            return {'Status':status,'Steps':steps,'Requests':count,'Parent':zone.to_text(),'Name':name.to_text(),'Note':'Отсутствие DS; данные дочерней зоны не валидированы.'}
        current=name; aliases=[]; seen=set()
        while True:
            check_stop()
            if current in seen or len(aliases)>8:raise ValueError('Цикл или лимит CNAME')
            seen.add(current);response=response_for(current,kind)
            if response.flags & dns.flags.TC or response.rcode() not in ((0,3) if negative else (0,)):
                raise ValueError('Нет полного поддерживаемого ответа')
            if negative and not response.answer:
                from dnssec_negative import exact_proof,nx_proofs,AmbiguousProof
                if response.rcode()==3:
                    proofs,zone,proof,ce=nx_proofs(response,current,kind)
                    for rr,sig in proofs:verify(rr,sig,zone,keys(zone))
                    return {'Status':'VALID_NXDOMAIN','Steps':steps,'Proof':proof,'ClosestEncloser':ce,'Requests':count,'CNAME':aliases,'CanonicalName':current.to_text(),'Note':'Подписанное NXDOMAIN с явным closest encloser; без opt-out.'}
                try:rr,sig,zone=exact_proof(response,current,kind)
                except AmbiguousProof:raise
                except ValueError:
                    from dnssec_wildcard import nodata
                    pairs,zone,proof,ce=nodata(response,current,kind)
                    for rr,sig in pairs:verify(rr,sig,zone,keys(zone))
                    return {'Status':'VALID_NODATA','Steps':steps,'Proof':proof,'ClosestEncloser':ce,'Wildcard':True,'Requests':count,'CNAME':aliases,'CanonicalName':current.to_text(),'Note':'Подписанное wildcard NODATA; без opt-out.'}
                verify(rr,sig,zone,keys(zone))
                return {'Status':'VALID_NODATA','Steps':steps,'Proof':rd.to_text(rr.rdtype),'Requests':count,'CNAME':aliases,'CanonicalName':current.to_text(),'Note':'Точное подписанное отсутствие типа; opt-out допустим только для точного NSEC3 без делегирования.'}
            # RFC 6672 §5.3.4: синтезированный CNAME не имеет отдельной подписи.
            # Подтверждаем подписанный DNAME и вычисляем цель самостоятельно.
            redirects=[r for r in response.answer if r.rdclass==1 and r.rdtype==rd.DNAME and r.name!=current and current.is_subdomain(r.name)]
            if redirects:
                if len(redirects)!=1 or len(redirects[0])!=1 or len(aliases)>=8:raise ValueError('Неоднозначный DNAME или лимит цепочки')
                rr=redirects[0];sig=get_set(response,rr.name,rd.RRSIG,rd.DNAME)
                zone=signer(sig,rr.name);verify(rr,sig,zone,keys(zone))
                prefix=current.relativize(rr.name);target=prefix.concatenate(rr[0].target)
                if not target.is_absolute() or target==current:raise ValueError('Некорректная цель DNAME')
                alias=get_set(response,current,rd.CNAME)
                if len(alias)!=1 or alias[0].target!=target:raise dns.dnssec.ValidationFailure('CNAME не соответствует подписанному DNAME')
                if kind!=rd.CNAME and any(r.name==current and r.rdtype==kind and r.rdclass==1 for r in response.answer):raise ValueError('DNAME и конечная запись не могут сосуществовать')
                aliases.append({'Owner':current.to_text(),'Target':target.to_text(),'Zone':zone.to_text(),'DNAMEOwner':rr.name.to_text()})
                if kind==rd.CNAME:
                    if negative:raise ValueError('Запрошенная запись существует')
                    return {'Status':'VALID','Steps':steps,'Records':[target.to_text()],'CNAME':aliases,'CanonicalName':target.to_text(),'Requests':count,'Note':'CNAME синтезирован из проверенного DNAME.'}
                current=target;continue
            try:rr,sig=signed(response,current,kind)
            except ValueError:
                if kind==rd.CNAME:raise
                # NXDOMAIN может содержать подписанный CNAME к отсутствующему имени.
                rr,sig=get_set(response,current,rd.CNAME),get_set(response,current,rd.RRSIG,rd.CNAME)
                if any(r.name==current and r.rdtype==kind and r.rdclass==1 for r in response.answer):raise ValueError("CNAME и конечная запись не могут сосуществовать")
                if len(rr)!=1 or len(aliases)>=8:raise ValueError('Некорректный CNAME или лимит цепочки')
                zone=signer(sig,current);verify_answer(rr,sig,zone,keys(zone),response)
                target=rr[0].target
                aliases.append({'Owner':current.to_text(),'Target':target.to_text(),'Zone':zone.to_text()})
                current=target;continue
            if kind!=rd.CNAME and any(r.name==current and r.rdtype==rd.CNAME for r in response.answer):raise ValueError('CNAME и конечная запись не могут сосуществовать')
            zone=signer(sig,current);verify_answer(rr,sig,zone,keys(zone),response)
            if negative:raise ValueError('Запрошенная запись существует')
            return {'Status':'VALID','Steps':steps,'Records':[x.to_text() for x in rr],'CNAME':aliases,'CanonicalName':current.to_text(),'Requests':count,'Note':'Положительные RRset, CNAME, DNAME и wildcard при наличии поддерживаемых подписанных доказательств.'}
    except Cancelled:raise
    except dns.dnssec.ValidationFailure as exc:return {'Status':'INVALID_SIGNATURE','Steps':steps,'Error':str(exc)[:300]}
    except Exception as exc:return {'Status':'INCONCLUSIVE','Steps':steps,'Error':str(exc)[:300]}


def probe(cfg,engine,name,kind,anchors,resolver='SYSTEM',transport='Auto',stop=None,negative=False,parent=None):
    checkpoint()
    if stop is not None and stop.is_set():raise Cancelled('Проверка остановлена')
    from dns_response import matches
    if resolver!='SYSTEM':resolver=engine.ip(resolver)
    entry=next((r for r in cfg['Resolvers'] if r['DNS']==resolver),{'DNS':resolver,'Name':resolver,'Group':'Custom'})
    deadline=time.monotonic()+60
    def request(owner,k):
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('Истёк бюджет цепочки')
        q=dns.message.make_query(owner,k,want_dnssec=True);q.flags|=dns.flags.CD
        r,_,_=engine.exchange(engine.load_dns(),q,entry,transport,min(remaining,cfg['DnsTimeoutSeconds']),cfg)
        checkpoint()
        if time.monotonic()>=deadline:raise TimeoutError('Истёк бюджет цепочки')
        if not matches(q,r):raise ValueError('Несоответствие ответа')
        return r
    return chain(request,name,kind,anchors,stop,negative,parent)
