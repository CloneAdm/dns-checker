"""Слой отображения Rich без сетевых запросов и графического терминала."""
import os
import sys
from collections import defaultdict
import answer_groups
from contextlib import contextmanager


def console(enabled=True):
    from rich.console import Console
    return Console(file=sys.stdout, no_color=not enabled or 'NO_COLOR' in os.environ,
                   highlight=False, markup=False)


def style(status):
    if status in ('OK','OPEN','SAME','MATCH','EXPECTED','GOOD'): return 'green'
    if status in ('SKIP','UNSUPPORTED','INFO','INCONCLUSIVE'): return 'dim'
    if status in ('NXDOMAIN','NO_RECORDS','PARTIAL','DIFFERENT','WARN','STATUS_CHANGE','IP_CHANGE'): return 'yellow'
    return 'red'


def menu(cfg, version):
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    c=console(cfg['Color'])
    t=Table(show_header=False, box=None, expand=True)
    t.add_column('Setting',style='cyan',width=26); t.add_column('Value',overflow='fold')
    for k,v in [('Domain',cfg['Domain']),('Resolver group / custom',f"{cfg['Group']} / {', '.join(cfg['Server']) or '-'}"),('Records / transport',f"{cfg['Type']} / {cfg['Transport']}"),('Workers / DNS timeout',f"{cfg['Workers']} / {cfg['DnsTimeoutSeconds']} s × {cfg['DnsTries']}"),('ICMP / count / timeout',f"{'OFF' if cfg['NoPing'] else 'ON'} / {cfg['Count']} / {cfg['TimeoutMs']} ms"),('Ports / connect timeout',f"{cfg['Ports']} / {cfg['ConnectTimeoutMs']} ms"),('Authority / interception',f"{cfg['Authoritative']} / {cfg['Interception']}"),('Expected IPs',', '.join(cfg['ExpectedIPs']) or '-'),('History / HTML / save',f"{cfg['History']} / {cfg['Html']} / {not cfg['NoSave']}"),('Watch interval',f"{cfg['WatchIntervalSeconds']} s"),('DNSSEC / colors',f"{cfg['Dnssec']} / {cfg['Color']}")]: t.add_row(k,str(v))
    c.print(Panel(t,title=f'DNS CHECKER {version}',subtitle='Interactive network diagnostics',border_style='cyan'))
    m=Table.grid(padding=(0,2),expand=True); m.add_column(ratio=1); m.add_column(ratio=1)
    for l,r in [('[1] Domain','[2] Resolver group'),('[3] Record type','[4] DNS transport'),('[5] Workers','[6] Toggle ICMP'),('[7] TCP ports','[8] Toggle authority'),('[9] Toggle interception','[C] Custom DNS'),('[T] Timeouts / counts','[E] Expected IPs'),('[O] Report options','[D] Toggle DNSSEC'),('[P] Preset: quick / full / DDNS','[S] Save local config'),('[R] Run diagnostics','[W] Monitor DDNS'),('[L] List resolvers','[Q] Quit')]:
        m.add_row(Text(l,style='bold cyan' if l.startswith(('[R]','[W]')) else ''),Text(r,style='bold cyan' if r.startswith('[W]') else ''))
    c.print(m)


def assessment(summary, queries, unique, ports, interception, cfg):
    """Оценка по наблюдаемым данным без выдуманного числового рейтинга."""
    out=[]
    def add(level, check, finding, action=''):
        out.append(dict(Level=level,Check=check,Finding=finding,Action=action))
    counts=summary['StatusCounts']; total=summary['Queries']; ok=summary['Successful']
    definitive=sum(counts.get(k,0) for k in ('OK','NXDOMAIN','NO_RECORDS'))
    add('GOOD' if ok==total and total else 'WARN' if ok else 'FAIL' if definitive else 'INCONCLUSIVE','DNS availability',f'{ok}/{total} положительных ответов; {definitive} определённых ответов', 'Проверьте ошибки и типы записей: NXDOMAIN/NO_RECORDS могут быть ожидаемыми.' if ok<total else '')
    agreement=answer_groups.analyze(queries)
    divergent=agreement['CrossResolverDivergentTypes']
    observed_variants=agreement['DivergentTypes']
    if divergent:
        add('WARN','DNS agreement','Разные наборы ответов независимых резолверов: '+', '.join(divergent),'Сравните TTL, NS и защищённые транспорты. CDN и кеш могут отличаться.')
    elif observed_variants:
        add('INCONCLUSIVE','DNS agreement','Наблюдаются варианты ответов без подтверждённого расхождения независимых резолверов в одном транспорте','Сравните одинаковый транспорт и повторите запросы.')
    elif agreement['ComparedTypes'] and not agreement['Unknown'] and not agreement['InvalidRows'] and not any(c['AmbiguousResolvers'] for c in agreement['RequestedCohorts']):
        add('GOOD','DNS agreement','Расхождений в сопоставимых определённых ответах не обнаружено')
    else:
        add('INCONCLUSIVE','DNS agreement','Недостаточно полных данных независимых резолверов для сравнения')
    if not cfg['Interception']: add('INFO','Interception signals','Не проверялось')
    if not cfg['Authoritative']: add('INFO','Authoritative DNS','Не проверялось')
    if cfg['NoPing']: add('INFO','ICMP','Отключено')
    else:
        checked=[r for r in unique if r['Ping'] in ('OK','PARTIAL','FAIL')]; reachable=sum(r['Ping'] in ('OK','PARTIAL') for r in checked)
        add('GOOD' if checked and reachable==len(checked) and all(r['Ping']=='OK' for r in checked) else 'WARN' if checked else 'INCONCLUSIVE','ICMP',f'{reachable}/{len(checked)} IP ответили; {len(unique)-len(checked)} не проверены или неопределённы','ICMP может блокироваться. Проверьте порт приложения.')
    if cfg['Ports']:
        opened=sum(r['Status']=='OPEN' for r in ports)
        add('GOOD' if ports and opened==len(ports) else 'WARN' if ports else 'INCONCLUSIVE','TCP services',f'{opened}/{len(ports)} TCP-соединений установлено','Установка TCP не подтверждает исправность приложения.')
    if cfg['Authoritative']: add('WARN' if summary['AuthorityDifferences'] else 'GOOD' if summary['AuthorityStatus']=='OK' else 'INCONCLUSIVE','Authoritative DNS',f"{summary['AuthorityStatus']}; {summary['AuthorityDifferences']} расхождений",'Поиск NS зависит от начального резолвера; расхождение не доказывает подмену.')
    if cfg['Interception']: add('WARN' if interception.get('Signals') else 'INFO' if interception.get('Conclusion')=='NO_POSITIVE_SIGNAL' else 'INCONCLUSIVE','Interception signals',interception.get('Conclusion','INCONCLUSIVE'),'Аномалии не доказывают перехват. Сравните с другой сетью.')
    if cfg['ExpectedIPs']: add('WARN' if summary['ExpectedMismatches'] else 'GOOD' if any(q.get('Expected')=='MATCH' for q in queries) and all(q.get('Expected') in ('MATCH','SKIP') for q in queries) else 'INCONCLUSIVE','Expected IP',f"{summary['ExpectedMismatches']} несовпадений")
    if cfg['History'] or cfg['Watch']: add('WARN' if summary['HistoryChanges'] or summary['MonitorEvents'] else 'INFO','DDNS history',f"{summary['HistoryCompared']} предыдущих запросов сопоставлено; {summary['HistoryChanges']} расхождений; {summary['MonitorEvents']} событий мониторинга")
    return out


CHECK_NAMES = {'DNS availability':'Доступность DNS','DNS agreement':'Совпадение DNS','ICMP':'ICMP','TCP services':'Сервисы TCP','Authoritative DNS':'Авторитетные DNS','Interception signals':'Признаки аномалий','Expected IP':'Ожидаемый IP','DDNS history':'История DDNS'}

def show_assessment(rows, enabled):
    from rich.table import Table
    from rich.text import Text
    from rich.panel import Panel
    c=console(enabled); t=Table(expand=True, show_lines=True)
    for name in ('Уровень','Проверка','Результат','Дальнейшие действия'): t.add_column(name,overflow='fold')
    for r in rows: t.add_row(Text(r['Level'],style=style(r['Level'])),CHECK_NAMES.get(r['Check'],r['Check']),r['Finding'],r['Action'] or '-')
    c.print(Panel(t,title='Оценка диагностики',border_style='cyan'))


@contextmanager
def live(total, enabled):
    from rich.progress import Progress, SpinnerColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn, MofNCompleteColumn, TextColumn
    if not (enabled and sys.stdout.isatty() and 'NO_COLOR' not in os.environ and total):
        yield lambda:None; return
    with Progress(SpinnerColumn(),TextColumn('Выполнение'),BarColumn(),TaskProgressColumn(),MofNCompleteColumn(),TimeElapsedColumn(),console=console(enabled),transient=True) as p:
        task=p.add_task('scan',total=total)
        yield lambda:p.advance(task)
