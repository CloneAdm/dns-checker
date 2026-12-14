"""Безопасный диагностический пакет: только разрешённые агрегаты, без исходных данных."""
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import statistics
import zipfile


def summarize(report):
    import observability
    observability.validate_report(report)
    # Не копируем имена, IP, URL, ошибки, метки агента, произвольные поля или конфигурацию.
    known={'OK','TIMEOUT','ERROR','NXDOMAIN','NO_RECORDS','SERVFAIL','REFUSED','UNSUPPORTED','TRUNCATED','FORMERR','NOTIMP','SKIP'}
    transports={'Auto','UDP','TCP','DoH','DoT','DoQ','H3'}
    rows=report['Queries'];groups={}
    for q in rows:
        label=q['Transport'] if q['Transport'] in transports else 'OTHER'
        groups.setdefault(label,[]).append(q)
    data={}
    for label,items in sorted(groups.items()):
        statuses=Counter(q['Status'] if q['Status'] in known else 'OTHER' for q in items)
        vals=sorted(float(q['DNS_ms']) for q in items if q['Status']=='OK' and type(q.get('DNS_ms')) in (int,float) and 0<=q['DNS_ms']<=1e7 and math.isfinite(q['DNS_ms']))
        data[label]={'Count':len(items),'Statuses':dict(statuses),'MedianMs':round(statistics.median(vals),3) if vals else None,'P95Ms':round(vals[math.ceil(.95*len(vals))-1],3) if vals else None}
    return {'Schema':1,'Queries':len(rows),'Transports':data,'Note':'Анонимные агрегаты; исходные отчёты, IP, домены, ошибки, токены и настройки не включены. Проверьте пакет перед передачей.'}


def create(path,report):
    from cancellation import checkpoint
    checkpoint()
    path=Path(path)
    if path.suffix.lower()!='.zip':raise ValueError('Выберите новый ZIP-файл')
    data=json.dumps(summarize(report),ensure_ascii=False,indent=2).encode('utf-8')
    manifest=json.dumps({'summary.json':hashlib.sha256(data).hexdigest()},indent=2).encode()
    # Временный файл и публикация без перезаписи; повреждённый ZIP не становится итоговым.
    import os,tempfile
    if path.exists() or path.is_symlink():raise FileExistsError('Файл назначения уже существует')
    fd,tmp=tempfile.mkstemp(prefix='.dns-checker-pack-',suffix='.partial',dir=path.parent);os.close(fd)
    try:
        with zipfile.ZipFile(tmp,'w',compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr('summary.json',data);z.writestr('SHA256.json',manifest)
        with zipfile.ZipFile(tmp) as z:
            if z.testzip() is not None or hashlib.sha256(z.read('summary.json')).hexdigest()!=json.loads(z.read('SHA256.json'))['summary.json']:raise ValueError('Не прошла проверка ZIP')
        with open(tmp,'r+b') as f:os.fsync(f.fileno())
        checkpoint()
        os.link(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
    return {'File':str(path),'Entries':2}
