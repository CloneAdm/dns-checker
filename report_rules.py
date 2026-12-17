"""Декларативные правила для сохранённых отчётов: только данные, без исполнения кода."""
import json
from pathlib import Path


def load(path):
    from cancellation import checkpoint
    checkpoint()
    path=Path(path)
    if path.stat().st_size>100_000:raise ValueError('Файл правил слишком большой')
    from strict_json import read_file
    rules=read_file(path)
    if not isinstance(rules,list) or not 1<=len(rules)<=50:raise ValueError('Нужно 1–50 правил')
    validate_rules(rules)
    return rules


def validate_rules(rules):
    from observability import NAME
    if not isinstance(rules,list) or not 1<=len(rules)<=50:raise ValueError('Нужно 1–50 правил')
    seen=set()
    for rule in rules:
        if not isinstance(rule,dict) or not isinstance(rule.get('name'),str) or not NAME.fullmatch(rule['name']) or rule['name'] in seen:raise ValueError('Нужно уникальное имя правила')
        seen.add(rule['name']);kind=rule.get('kind')
        bounds={'dns-min-percent':('minimum',0,100),'tcp-open':('port',1,65535),'http-status':('status',100,599),'dns-p95-ms':('maximum_ms',1,600000),'http-max-ms':('maximum_ms',1,600000),'tls-min-days':('minimum_days',0,3650)}
        if kind=='icmp-positive':
            if set(rule)!={'name','kind'}:raise ValueError('icmp-positive не имеет параметров')
        elif isinstance(kind,str) and kind in bounds:
            field,lo,hi=bounds[kind]
            if set(rule)!={'name','kind',field} or type(rule[field]) is not int or not lo<=rule[field]<=hi:raise ValueError(f'{field}: {lo}–{hi}')
        else:raise ValueError('Неизвестный тип правила')
    return rules


def _all(states):
    if any(v is False for v in states):return False
    if not states or any(v is None for v in states):return None
    return True


def _dns_evidence(report):
    from cancellation import checkpoint
    from observability import measurement_key,measurement_addresses
    summary=report['Summary'];rows=report['Queries'];keys=set();addresses=set();positive=[]
    try:
        for row in rows:
            checkpoint()
            key=measurement_key(row)
            if key in keys:return None
            keys.add(key);ips=measurement_addresses(row);addresses.update(ips)
            if row['Status']=='OK':positive.append(row)
    except (ValueError,TypeError,KeyError):return None
    if summary['Queries']!=len(rows) or summary['Successful']!=len(positive) or summary['UniqueIPs']!=len(addresses):return None
    return positive


def _duration(value):
    import math
    return type(value) in (int,float) and 0<=value<=1e7 and math.isfinite(value)


def evaluate(report,rules):
    from cancellation import checkpoint
    checkpoint()
    from observability import validate_report
    validate_report(report);validate_rules(rules)
    results=[];dns_evidence=None;dns_checked=False
    for rule in rules:
        checkpoint()
        name=rule['name'];kind=rule['kind'];observed=None;ok=None
        if kind in ('dns-min-percent','dns-p95-ms'):
            if not dns_checked:dns_evidence=_dns_evidence(report);dns_checked=True
            if dns_evidence is not None:
                total=len(report['Queries']);positive=len(dns_evidence)
                if kind=='dns-min-percent' and total:
                    observed=round(100*positive/total,2);ok=100*positive>=rule['minimum']*total
                elif kind=='dns-p95-ms':
                    import math
                    values=[q.get('DNS_ms') for q in dns_evidence]
                    if values and all(_duration(v) for v in values):
                        observed=sorted(values)[math.ceil(.95*len(values))-1];ok=observed<=rule['maximum_ms']
        elif kind=='http-max-ms':
            source=report.get('Network',{}).get('HTTP',[])
            observed=[r.get('Elapsed_ms') if isinstance(r,dict) and type(r.get('HTTPStatus')) is int and 100<=r['HTTPStatus']<=599 and _duration(r.get('Elapsed_ms')) else None for r in source] if isinstance(source,list) else []
            ok=_all([v<=rule['maximum_ms'] if v is not None else None for v in observed])
        elif kind=='tls-min-days':
            source=report.get('Network',{}).get('HTTP',[])
            observed=[]
            if isinstance(source,list):
                for row in source:
                    checkpoint()
                    tls=row.get('TLS') if isinstance(row,dict) else None
                    days=tls.get('Days') if isinstance(tls,dict) and tls.get('Status') in ('OK','EXPIRING') else None
                    observed.append(days if type(days) is int and -3650<=days<=36500 else None)
            ok=_all([v>=rule['minimum_days'] if v is not None else None for v in observed])
        elif kind=='tcp-open':
            source=report.get('Ports',[])
            rows=[r for r in source if isinstance(r,dict) and type(r.get('Port')) is int and r['Port']==rule['port']] if isinstance(source,list) else []
            observed=[r.get('Status') for r in rows]
            if isinstance(source,list) and any(not isinstance(r,dict) or type(r.get('Port')) is not int or not 1<=r['Port']<=65535 for r in source):observed.append(None)
            ok=_all([True if s=='OPEN' else False if s in ('REFUSED','TIMEOUT','CLOSED') else None for s in observed])
        elif kind=='http-status':
            rows=report.get('Network',{}).get('HTTP',[]);observed=[r.get('HTTPStatus') if isinstance(r,dict) else None for r in rows] if isinstance(rows,list) else []
            ok=_all([x==rule['status'] if type(x) is int and 100<=x<=599 else None for x in observed])
        elif kind=='icmp-positive':
            source=report.get('UniqueIPs',[])
            observed=[r.get('Ping') if isinstance(r,dict) else None for r in source] if isinstance(source,list) else []
            ok=_all([True if s in ('OK','PARTIAL') else False if s=='FAIL' else None for s in observed])
        # Для любого отчёта проверяем покрытие фактических положительных DNS-ответов.
        if kind in ('icmp-positive','tcp-open') and ok is True:
            if not dns_checked:dns_evidence=_dns_evidence(report);dns_checked=True
            if dns_evidence is None:ok=None
        if kind in ('icmp-positive','tcp-open') and ok is True:
            import ipaddress
            def normalized(value):return str(ipaddress.ip_address(value))
            try:
                expected={normalized(ip) for q in report['Queries'] if q['Status']=='OK' for ip in q['Records']}
                measured=report.get('UniqueIPs',[]) if kind=='icmp-positive' else rows
                measured_ips=[normalized(r['IP']) for r in measured if isinstance(r,dict) and isinstance(r.get('IP'),str)]
                covered=set(measured_ips)
                if not expected or expected!=covered or len(measured_ips)!=len(measured) or len(measured_ips)!=len(covered) or len(expected)!=report['Summary']['UniqueIPs']:ok=None
            except (ValueError,TypeError):ok=None
        # Планировщик ограничивает выборку IP; неполное покрытие не означает PASS.
        probes=report.get('Network',{}).get('ScheduledProbes',{})
        if kind in ('icmp-positive','tcp-open') and ok is True and 'ScheduledProbes' in report.get('Network',{}):
            total=probes.get('TotalIPs') if isinstance(probes,dict) else None; selected=probes.get('SelectedIPs') if isinstance(probes,dict) else None
            if type(total) is int and isinstance(selected,list):
                measured=report.get('UniqueIPs',[]) if kind=='icmp-positive' else rows
                try:
                    chosen=[normalized(ip) for ip in selected if isinstance(ip,str)]
                    if len(chosen)!=len(selected) or total!=len(chosen) or len(set(chosen))!=len(chosen) or set(chosen)!=expected or set(chosen)!=covered or not chosen:ok=None
                except (ValueError,TypeError):ok=None
            else:ok=None
        results.append({'Name':name,'Kind':kind,'Status':'UNKNOWN' if ok is None else 'PASS' if ok else 'FAIL','Observed':observed})
    checkpoint()
    return {'Results':results,'Status':'FAIL' if any(r['Status']=='FAIL' for r in results) else 'UNKNOWN' if any(r['Status']=='UNKNOWN' for r in results) else 'PASS','Note':'Только наблюдения из отчёта, не доказательство причины сбоя.'}
