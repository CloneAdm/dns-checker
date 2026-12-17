"""Статистика наблюдаемых измерений; не расчёт договорного SLA и не экстраполяция простоя."""
import datetime as dt
import json
import math


MAX_VERIFIED=10000


def received_elapsed(value,cutoff,days):
    """Only canonical UTC index timestamps participate in a UTC window."""
    stamp=dt.datetime.fromisoformat(value)
    if stamp.utcoffset()!=dt.timedelta(0) or stamp.isoformat()!=value:
        raise ValueError('Неканоническое время получения UTC')
    elapsed=(stamp-cutoff).total_seconds()
    if not 0<=elapsed<=days*86400:raise ValueError('Время вне окна')
    return elapsed


def summarize(store,agent,profile,domain,days=1,minimum=75,rules=None,interval=None,now=None,*,verify=False):
    from cancellation import checkpoint
    checkpoint()
    from observability import NAME,MAX_REPORT
    if not all(isinstance(x,str) and NAME.fullmatch(x) for x in (agent,profile)) or not isinstance(domain,str) or not domain or len(domain)>253 or any(not c.isprintable() or c.isspace() for c in domain):raise ValueError('Укажите одного агента, профиль и домен')
    if type(days) is not int or days not in (1,7,30) or type(minimum) is not int or not 0<=minimum<=100:raise ValueError('Период 1/7/30 дней, порог 0–100')
    if interval is not None and (type(interval) is not int or not 30<=interval<=86400):raise ValueError('Интервал 30–86400 секунд')
    if type(verify) is not bool:raise ValueError('Проверка отчётов требует логический флаг')
    if rules is not None:
        from report_rules import validate_rules
        validate_rules(rules)
    if now is None:now=dt.datetime.now(dt.timezone.utc)
    if not isinstance(now,dt.datetime) or now.tzinfo is None or now.utcoffset() is None:raise ValueError('Требуется время с часовым поясом')
    now=now.astimezone(dt.timezone.utc);cutoff=now-dt.timedelta(days=days)
    params=(agent,profile,domain,cutoff.isoformat(),now.isoformat())
    where=' WHERE agent=? AND profile=? AND domain=? AND received>=? AND received<=?'
    # Повреждённые индексированные значения не считаются измерениями.
    valid="typeof(queries)='integer' AND typeof(successful)='integer' AND queries BETWEEN 0 AND 100000 AND successful BETWEEN 0 AND queries"
    counts={'PASS':0,'FAIL':0,'UNKNOWN':0};slots=set();max_gap=0;first=None;last=None;truncated=False;invalid_times=0;valid_times=0
    verified=invalid=verified_queries=verified_positive=assessed=rule_errors=0;verified_slots=set()
    with store.connect() as c:
        # Один снимок истории для всех агрегатов и покрытия интервалов.
        c.execute('BEGIN')
        total,queries,ok=c.execute(f'SELECT count(*),coalesce(sum(CASE WHEN {valid} THEN queries ELSE 0 END),0),coalesce(sum(CASE WHEN {valid} THEN successful ELSE 0 END),0) FROM runs'+where,params).fetchone()
        # SQL-агрегаты по всему интервалу, правила по последним максимум 10000 отчётам.
        if rules is None and not verify:
            passes,failures=c.execute(f'SELECT coalesce(sum(CASE WHEN {valid} AND queries>0 AND 100*successful>=?*queries THEN 1 ELSE 0 END),0),coalesce(sum(CASE WHEN {valid} AND queries>0 AND 100*successful<?*queries THEN 1 ELSE 0 END),0) FROM runs'+where,(minimum,minimum,*params)).fetchone()
            counts.update(PASS=passes,FAIL=failures,UNKNOWN=total-passes-failures)
        else:
            from report_rules import evaluate
            from observability import decode_indexed_report
            from collector_validation import validate
            for row in c.execute('SELECT CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END,domain,queries,successful,ips,received FROM runs'+where+' ORDER BY received DESC,id DESC LIMIT ?',(MAX_REPORT,*params,MAX_VERIFIED)):
                checkpoint();assessed+=1
                try:
                    report=decode_indexed_report(tuple(row)[:5]);summary=report['Summary']
                    if verify:
                        validate(report)
                        elapsed=received_elapsed(row[5],cutoff,days)
                        verified+=1;verified_queries+=summary['Queries'];verified_positive+=summary['Successful']
                        if interval:verified_slots.add(min(math.ceil(days*86400/interval)-1,int(elapsed//interval)))
                except (ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
                    counts['UNKNOWN']+=1
                    if verify:invalid+=1
                    continue
                try:
                    if rules is None:
                        q,s=summary['Queries'],summary['Successful']
                        status='UNKNOWN' if not q else 'PASS' if 100*s>=minimum*q else 'FAIL'
                    else:
                        status=evaluate(report,rules)['Status']
                        if not isinstance(status,str) or status not in counts:raise ValueError('Некорректный результат правила')
                except (ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
                    rule_errors+=1;status='UNKNOWN'
                checkpoint()
                counts[status]+=1
            truncated=total>MAX_VERIFIED
        if interval:
            for row in c.execute('SELECT received FROM runs'+where+' ORDER BY received',params):
                checkpoint()
                try:
                    elapsed=received_elapsed(row[0],cutoff,days)
                except (ValueError,TypeError,OverflowError):
                    invalid_times+=1;continue
                valid_times+=1
                if first is None:first=elapsed
                slots.add(min(math.ceil(days*86400/interval)-1,int(elapsed//interval)))
                if last is not None:max_gap=max(max_gap,elapsed-last)
                last=elapsed
    checkpoint()
    known=counts['PASS']+counts['FAIL']
    result={'Agent':agent,'Profile':profile,'Domain':domain,'Days':days,'FromUTC':cutoff.isoformat(),'ToUTC':now.isoformat(),'Reports':total,'DNSQueries':queries,'DNSPositive':ok,'DNSPositivePercent':round(100*ok/queries,2) if queries else None,'Checks':counts,'ObservedSuccessPercent':round(100*counts['PASS']/known,2) if known else None,'RuleSamplesTruncated':truncated,'Criterion':'Пользовательские правила' if rules is not None else f'Доля положительных DNS >= {minimum}%','Note':'Доля успешных сохранённых измерений по времени получения. UNKNOWN и пропуски не являются доступностью; это не временной SLA.'}
    result['EvidenceMode']='VERIFIED_PAYLOAD' if verify else 'RULES_PAYLOAD' if rules is not None else 'INDEX_ONLY'
    result['UnassessedReports']=total-sum(counts.values())
    result['RuleEvaluationErrors']=rule_errors
    if verify:result['Verification']={'Assessed':assessed,'Valid':verified,'Invalid':invalid,'DNSQueries':verified_queries,'DNSPositive':verified_positive,'DNSPositivePercent':round(100*verified_positive/verified_queries,2) if verified_queries else None}
    if interval:
        expected=math.ceil(days*86400/interval)
        result['Coverage']={'IntervalSeconds':interval,'ExpectedSlots':expected,'ObservedSlots':len(slots),'MissingSlots':expected-len(slots),'LargestInternalGapSeconds':round(max_gap,2) if valid_times>1 else None,'InvalidTimestamps':invalid_times,'LeadingUnobservedSeconds':round(first,2) if first is not None else None,'TrailingUnobservedSeconds':round(days*86400-last,2) if last is not None else None}
        if verify:result['Coverage']['VerifiedSlots']=len(verified_slots)
    return result
