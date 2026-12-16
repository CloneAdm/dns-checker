"""Резервное копирование SQLite через online backup, восстановление только в новый файл."""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import time
import tempfile
import json
import ipaddress
import datetime as dt


def open_readonly(path):
    path=Path(path).resolve(strict=True)
    conn=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=10)
    try:
        conn.execute('PRAGMA trusted_schema=OFF')
        conn.execute('PRAGMA query_only=ON')
        return conn
    except sqlite3.Error:
        conn.close();raise


def check(conn):
    from cancellation import checkpoint
    checkpoint()
    result=conn.execute('PRAGMA quick_check').fetchall()
    if result != [('ok',)]:raise ValueError('Проверка целостности SQLite не пройдена')
    checkpoint()
    if conn.execute('PRAGMA foreign_key_check').fetchone():raise ValueError('Нарушена ссылочная целостность SQLite')
    tables={r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {'runs','outbox','incidents'} <= tables:raise ValueError('Не база DNS Checker')
    counts={}
    for key in ('runs','outbox','incidents','notifications','telegram_outbox','incident_actions','agent_heartbeat'):
        checkpoint()
        if key in tables:counts[key]=conn.execute('SELECT count(*) FROM '+key).fetchone()[0]
    checkpoint()
    return counts


def inspect(path):
    from cancellation import checkpoint
    checkpoint()
    with closing(open_readonly(path)) as conn:
        conn.execute('BEGIN')
        return {'Status':'OK','Counts':check(conn),'Bytes':Path(path).stat().st_size}


def backup(source, destination):
    from cancellation import checkpoint
    checkpoint()
    source=Path(source).resolve(strict=True); destination=Path(destination)
    if source==destination.resolve():raise ValueError('Источник и назначение совпадают')
    if destination.exists() or destination.is_symlink():raise FileExistsError('Файл назначения уже существует')
    # Файл виден под итоговым именем только после успешного копирования и проверки.
    # Hard link публикует без перезаписи даже при гонке; на неподдерживающей ФС — явная ошибка.
    with closing(open_readonly(source)) as src:
        fd,temporary=tempfile.mkstemp(prefix='.dns-checker-backup-',suffix='.partial',dir=destination.parent);os.close(fd)
        try:
            with closing(sqlite3.connect(temporary,timeout=10)) as dst:
                deadline=time.monotonic()+120
                def progress(*_):
                    checkpoint()
                    if time.monotonic()>deadline:raise TimeoutError('Превышен срок резервного копирования')
                src.backup(dst,pages=128,progress=progress,sleep=0.05)
                dst.execute('PRAGMA trusted_schema=OFF')
                dst.execute('PRAGMA journal_mode=DELETE')
                counts=check(dst)
            with open(temporary,'r+b') as saved:os.fsync(saved.fileno())
            checkpoint()
            os.link(temporary,destination)
        finally:
            Path(temporary).unlink(missing_ok=True)
    return {'Status':'OK','Counts':counts,'Bytes':destination.stat().st_size,'Path':str(destination)}


def audit(path,limit=1000):
    """Неизменяющая проверка согласованности строк истории и JSON-сводок."""
    from cancellation import checkpoint
    checkpoint()
    if type(limit) is not int or not 1<=limit<=10000:raise ValueError('Лимит аудита 1–10000')
    from observability import validate_report,MAX_REPORT,NAME
    bad=0;checked=0;examples=[]
    from strict_json import loads
    with closing(open_readonly(path)) as conn:
        conn.execute('BEGIN')
        counts=check(conn)
        for ident,received,agent,profile,domain,queries,successful,ips,payload in conn.execute('SELECT id,received,agent,profile,domain,queries,successful,ips,CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END FROM runs ORDER BY received DESC,id DESC LIMIT ?',(MAX_REPORT,limit)):
            checkpoint()
            checked+=1
            try:
                if not all(isinstance(v,str) and NAME.fullmatch(v) for v in (agent,profile)):raise ValueError('Некорректное имя агента или профиля')
                stamp=dt.datetime.fromisoformat(received)
                if stamp.tzinfo is None or stamp.utcoffset() is None:raise ValueError('Время отчёта без часового пояса')
                r=loads(payload);validate_report(r);summary=r['Summary']
                if len(r['Queries'])!=summary['Queries'] or sum(q['Status']=='OK' for q in r['Queries'])!=summary['Successful']:raise ValueError('Расхождение строк и счётчиков')
                if any((q['Status']=='OK')!=bool(q['Records']) for q in r['Queries']):raise ValueError('Статус DNS не соответствует записям')
                identities=[(q['DNS'] if q['DNS']=='SYSTEM' else str(ipaddress.ip_address(q['DNS'])),q['Type'],q['Transport'],q.get('ResolverPort',53)) for q in r['Queries']]
                if len(set(identities))!=len(identities):raise ValueError('Повторяющиеся DNS-строки')
                for q in r['Queries']:
                    addresses=[ipaddress.ip_address(ip) for ip in q['Records']]
                    if q['Type'] not in ('A','AAAA') or any(ip.version!=(4 if q['Type']=='A' else 6) for ip in addresses) or len(set(addresses))!=len(addresses):raise ValueError('Неоднозначные адреса DNS')
                observed={str(ipaddress.ip_address(ip)) for q in r['Queries'] for ip in q['Records']}
                if len(observed)!=summary['UniqueIPs']:raise ValueError('Расхождение фактических IP и сводки')
                if (summary['Domain'],summary['Queries'],summary['Successful'],summary['UniqueIPs'])!=(domain,queries,successful,ips):raise ValueError('Расхождение индекса и JSON')
            except (ValueError,TypeError,KeyError,RecursionError,OverflowError):
                bad+=1
                if len(examples)<20:examples.append(ident)
    checkpoint()
    return {'Status':'INCONSISTENT' if bad else 'OK','Checked':checked,'Total':counts['runs'],'Truncated':checked<counts['runs'],'Inconsistent':bad,'Examples':examples,'Note':'Аудит не исправляет данные и не меняет базу.'}


MAX_EXPORT_BYTES=32*1024*1024


def export_history(source,destination,limit=1000,agent=None,profile=None,domain=None,include_payload=False):
    """Локальный JSONL, один SQLite-снимок, публикация только целого файла."""
    from cancellation import checkpoint
    from observability import Store,NAME,MAX_REPORT,decode_indexed_report
    checkpoint()
    if type(limit) is not int or not 1<=limit<=10000:raise ValueError('Лимит экспорта 1–10000')
    if type(include_payload) is not bool:raise ValueError('Явное логическое разрешение содержимого отчётов')
    where=[];params=[]
    for key,value in (('agent',agent),('profile',profile),('domain',domain)):
        if value is None:continue
        if not isinstance(value,str) or not value or len(value)>(253 if key=='domain' else 64) or any(not ch.isprintable() or ch.isspace() for ch in value) or key!='domain' and not NAME.fullmatch(value):raise ValueError('Некорректный фильтр экспорта')
        where.append(key+'=?');params.append(value)
    source=Path(source).resolve(strict=True);destination=Path(destination)
    if source==destination.resolve():raise ValueError('Источник и назначение совпадают')
    if destination.exists() or destination.is_symlink():raise FileExistsError(destination)
    columns='id,received,agent,profile,domain,queries,successful,ips'
    sql='SELECT '+columns+(',CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload ELSE NULL END' if include_payload else '')+' FROM runs'+(' WHERE '+' AND '.join(where) if where else '')+' ORDER BY received DESC,id DESC LIMIT ?'
    if include_payload:params.insert(0,MAX_REPORT)
    fd,temp=tempfile.mkstemp(prefix='.dns-checker-export-',suffix='.partial',dir=destination.parent)
    count=0;size=0;truncated=False
    try:
        with os.fdopen(fd,'wb') as output,closing(open_readonly(source)) as conn:
            conn.execute('BEGIN')
            def write(value):
                nonlocal size
                checkpoint()
                raw=(json.dumps(value,ensure_ascii=False,allow_nan=False,separators=(',',':'))+'\n').encode('utf-8')
                if size+len(raw)>MAX_EXPORT_BYTES:raise ValueError('Превышен бюджет размера экспорта')
                output.write(raw);size+=len(raw)
            write({'Kind':'Header','Schema':1,'IncludePayload':include_payload})
            for row in conn.execute(sql,(*params,limit+1)):
                checkpoint()
                if count==limit:truncated=True;break
                ident,received,a,p,d,q,s,i=row[:8]
                Store.history_cursor(received,ident)
                if not all(isinstance(v,str) and NAME.fullmatch(v) for v in (a,p)) or not isinstance(d,str) or not 1<=len(d)<=253 or any(not ch.isprintable() or ch.isspace() for ch in d) or not all(type(v) is int and 0<=v<=100000 for v in (q,s,i)) or s>q:raise ValueError('Повреждённая строка истории; выполните аудит')
                item={'Kind':'Run',**dict(zip(columns.split(','),row[:8]))}
                if include_payload:item['Report']=decode_indexed_report((row[8],d,q,s,i))
                write(item);count+=1
            write({'Kind':'End','Count':count,'Truncated':truncated})
            output.flush();os.fsync(output.fileno())
        checkpoint()
        os.link(temp,destination)
    finally:
        Path(temp).unlink(missing_ok=True)
    return {'Status':'OK','Path':str(destination),'Count':count,'Truncated':truncated,'Bytes':size,'IncludePayload':include_payload}
