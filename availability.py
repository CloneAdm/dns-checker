"""Статистика наблюдаемых измерений; не расчёт договорного SLA и не экстраполяция простоя."""
import datetime as dt
import json
import math


def summarize(store,agent,profile,domain,days=1,minimum=75,rules=None,interval=None,now=None):
    from cancellation import checkpoint
    checkpoint()
    from observability import NAME,MAX_REPORT
    if not all(isinstance(x,str) and NAME.fullmatch(x) for x in (agent,profile)) or not isinstance(domain,str) or not domain or len(domain)>253 or any(not c.isprintable() or c.isspace() for c in domain):raise ValueError('Укажите одного агента, профиль и домен')
    if type(days) is not int or days not in (1,7,30) or type(minimum) is not int or not 0<=minimum<=100:raise ValueError('Период 1/7/30 дней, порог 0–100')
    if interval is not None and (type(interval) is not int or not 30<=interval<=86400):raise ValueError('Интервал 30–86400 секунд')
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
    counts={'PASS':0,'FAIL':0,'UNKNOWN':0};slots=set();max_gap=0;last=None;truncated=False;invalid_times=0;valid_times=0
    with store.connect() as c:
        # Один снимок истории для всех агрегатов и покрытия интервалов.
        c.execute('BEGIN')
        total,queries,ok=c.execute(f'SELECT count(*),coalesce(sum(CASE WHEN {valid} THEN queries ELSE 0 END),0),coalesce(sum(CASE WHEN {valid} THEN successful ELSE 0 END),0) FROM runs'+where,params).fetchone()
        # SQL-агрегаты по всему интервалу, правила по последним максимум 10000 отчётам.
        if rules is None:
            passes,failures=c.execute(f'SELECT coalesce(sum(CASE WHEN {valid} AND queries>0 AND 100*successful>=?*queries THEN 1 ELSE 0 END),0),coalesce(sum(CASE WHEN {valid} AND queries>0 AND 100*successful<?*queries THEN 1 ELSE 0 END),0) FROM runs'+where,(minimum,minimum,*params)).fetchone()
            counts.update(PASS=passes,FAIL=failures,UNKNOWN=total-passes-failures)
        else:
            from report_rules import evaluate
            from strict_json import loads
            for row in c.execute('SELECT CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END,domain,queries,successful,ips FROM runs'+where+' ORDER BY received DESC,id DESC LIMIT 10000',(MAX_REPORT,*params)):
                checkpoint()
                try:
                    report=loads(row[0]);summary=report['Summary']
                    if (summary['Domain'],summary['Queries'],summary['Successful'],summary['UniqueIPs'])!=tuple(row)[1:]:raise ValueError('Индекс и JSON не согласованы')
                    status=evaluate(report,rules)['Status']
                except (ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):status='UNKNOWN'
                counts[status]+=1
            truncated=total>10000
        if interval:
            for row in c.execute('SELECT received FROM runs'+where+' ORDER BY received',params):
                checkpoint()
                try:
                    stamp=dt.datetime.fromisoformat(row[0]);elapsed=(stamp-cutoff).total_seconds()
                    if not 0<=elapsed<=days*86400:raise ValueError('Вне окна')
                except (ValueError,TypeError,OverflowError):
                    invalid_times+=1;continue
                valid_times+=1
                slots.add(min(math.ceil(days*86400/interval)-1,int(elapsed//interval)))
                if last is not None:max_gap=max(max_gap,elapsed-last)
                last=elapsed
    checkpoint()
    known=counts['PASS']+counts['FAIL']
    result={'Agent':agent,'Profile':profile,'Domain':domain,'Days':days,'FromUTC':cutoff.isoformat(),'ToUTC':now.isoformat(),'Reports':total,'DNSQueries':queries,'DNSPositive':ok,'DNSPositivePercent':round(100*ok/queries,2) if queries else None,'Checks':counts,'ObservedSuccessPercent':round(100*counts['PASS']/known,2) if known else None,'RuleSamplesTruncated':truncated,'Criterion':'Пользовательские правила' if rules is not None else f'Доля положительных DNS >= {minimum}%','Note':'Доля успешных сохранённых измерений по времени получения. UNKNOWN и пропуски не являются доступностью; это не временной SLA.'}
    if interval:
        expected=math.ceil(days*86400/interval)
        result['Coverage']={'IntervalSeconds':interval,'ExpectedSlots':expected,'ObservedSlots':len(slots),'MissingSlots':expected-len(slots),'LargestInternalGapSeconds':round(max_gap,2) if valid_times>1 else None,'InvalidTimestamps':invalid_times}
    return result
