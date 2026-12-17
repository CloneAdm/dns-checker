"""Аудит каталога без автоматической подмены адресов и без внешнего запроса по умолчанию."""
from collections import Counter
import copy


def audit(cfg,engine,probe=False,stop=None):
    from cancellation import checkpoint
    checkpoint()
    if type(probe) is not bool:raise ValueError('probe: требуется bool')
    from diagnostics_lab import validate_catalog
    entries=validate_catalog(cfg['Resolvers'],engine,cfg)
    counts=Counter(row['Group'] for row in entries)
    rows=[]
    for row in entries:
        checkpoint()
        transports=['Auto','UDP','TCP']+[t for t in ('DoH','DoT') if row.get(t)]
        rows.append({'Name':row['Name'],'DNS':row['DNS'],'Group':row['Group'],'Enabled':row.get('Enabled',True),'Port':row.get('Port',cfg['Port']),'Transports':transports,'ISPRestricted':row['Group']=='ISP'})
    result={'Entries':len(rows),'Enabled':sum(r['Enabled'] for r in rows),'Groups':dict(counts),'Rows':rows,'ProbeStatus':'NOT_RUN','Note':'Проверка структуры, не официальное подтверждение адресов. ISP DNS могут быть доступны только абонентам.'}
    if not probe:return result
    import cancellation
    current={**copy.deepcopy(cfg),'Resolvers':entries,'Group':'All','Server':[],'Domain':'example.com','Type':'A','Transport':'Auto','DnsTries':1}
    selected=engine.select_resolvers(current)
    try:
        with cancellation.scope(stop):
            result['Probes']=engine.parallel(list(engine.jobs_for(current,selected)),lambda r,k,t:engine.query(current,r,k,t),min(8,cfg['Workers']),lambda *_:None)
        result['ProbeStatus']='COMPLETED'
    except cancellation.Cancelled:result['ProbeStatus']='CANCELLED'
    result['ProbeDomain']='example.com';result['ProbeNote']='Один Auto-запрос на включённый DNS; не доказывает работоспособность всех транспортов и не меняет каталог.'
    return result
