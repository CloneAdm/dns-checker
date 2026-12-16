"""Локальные инструменты рабочего пространства: профили, повторные запросы и отчёты."""
import copy
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

# Профили не содержат токенов, путей к БД, каталогов резолверов или истории.
PROFILE_KEYS = frozenset('Domain Group Type Transport Server Ports ExpectedIPs Workers Count TimeoutMs DnsTimeoutSeconds DnsTries ConnectTimeoutMs NoPing Authoritative Interception Dnssec History Html PublicIP WANIPv4 Trace Route RouteMode HTTP PinnedHTTPS HTTPURLs ASN SQLite NetworkProfile Interface InterfaceFamily NetworkTimeout TcpOnly'.split())


def profile_snapshot(cfg):
    return copy.deepcopy({k: cfg[k] for k in PROFILE_KEYS if k in cfg})


def validated(cfg, engine):
    """Проверяет конфигурацию тем же валидатором, что и CLI."""
    import contextlib
    import io
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)/'settings.json'
        p.write_text(json.dumps(cfg, ensure_ascii=False), encoding='utf-8')
        errors = io.StringIO()
        try:
            with contextlib.redirect_stderr(errors):
                return engine.parse_args(['--config', str(p), '--run'])[:2]
        except SystemExit as exc:
            lines=errors.getvalue().strip().splitlines()
            raise ValueError(lines[-1] if lines else 'Проверка конфигурации завершилась без диагностики') from exc


def copy_text(text):
    """Возвращает имя реально сработавшего системного механизма или None."""
    options = [(['clip.exe'], 'utf-16le')] if os.name == 'nt' else [(['pbcopy'], 'utf-8')] if sys.platform == 'darwin' else [(['wl-copy'], 'utf-8'), (['xclip', '-selection', 'clipboard'], 'utf-8'), (['xsel', '--clipboard', '--input'], 'utf-8')]
    for cmd, encoding in options:
        if not shutil.which(cmd[0]): continue
        try:
            # X11/Wayland могут запускать процесс-владельца буфера; не захватываем stdout.
            subprocess.run(cmd, input=text.encode(encoding), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=True)
            return cmd[0]
        except (OSError, subprocess.SubprocessError): continue
    return None


def export_query(root, row, domain, engine):
    """Экспорт только выбранной строки; новый файл без перезаписи."""
    folder = Path(root)/'reports'; folder.mkdir(parents=True, exist_ok=True)
    name = folder/f'dns-row-{uuid.uuid4().hex}.csv'
    data = {**row, 'Domain': domain}
    fields = ['Domain'] + [k for k in data if k!='Domain']
    fd, temporary = tempfile.mkstemp(prefix='.dns-row-',suffix='.partial',dir=folder)
    try:
        with os.fdopen(fd,'w',encoding='utf-8-sig',newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fields); writer.writeheader()
            writer.writerow({k: engine.safe_csv(json.dumps(v, ensure_ascii=False) if isinstance(v,(list,dict)) else v) for k,v in data.items()})
            f.flush();os.fsync(f.fileno())
        os.link(temporary,name)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return name


def retry_jobs(cfg, selected, row, all_transports=False):
    """Использует исходный каталог запуска, а не изменённые параметры меню."""
    resolver = next((r for r in selected if r['DNS']==row.get('DNS') and r['Name']==row.get('Provider') and r.get('Port',cfg['Port'])==row.get('ResolverPort',cfg['Port'])), None)
    if resolver is None: raise ValueError('Исходный резолвер не найден; выполните новую диагностику')
    transports = ['UDP','TCP']+[t for t in ('DoH','DoT') if resolver.get(t)] if all_transports else [row.get('Transport','Auto')]
    return [(resolver,row['Type'],t) for t in transports]


def table_view(report, key, engine):
    """Отдельные панели не смешивают пропуск проверки с ошибкой."""
    network = report.get('Network',{})
    if key=='icmp':
        rows=report.get('UniqueIPs',[]); fields=('IP','Ping','RTT_ms','Loss_pct','Resolvers'); title='ICMP / уникальные IP'
    elif key=='tcp':
        rows=report.get('Ports',[]); fields=('IP','Port','Status','Connect_ms','Error'); title='TCP / доступность портов'
    elif key=='http':
        rows=network.get('HTTP',[])+network.get('PinnedHTTPS',[]); fields=('URL','IP','Host','Status','HTTPStatus','Elapsed_ms','Error'); title='HTTP / HTTPS'
    elif key=='tls':
        rows=[{'URL':r.get('URL'),**r['TLS']} for r in network.get('HTTP',[]) if isinstance(r.get('TLS'),dict)]
        rows += [{'IP':r.get('IP'),'Status':r.get('TLS','SKIP'),'Version':r.get('TLSVersion'),'Expires':r.get('Expires'),'Error':r.get('Error')} for r in network.get('PinnedHTTPS',[])]
        fields=('URL','IP','Status','Version','Expires','Days','Issuer','Error'); title='TLS / сертификаты'
    else: return ['СЕТЕВАЯ ДИАГНОСТИКА', '', json.dumps(network,ensure_ascii=False,indent=2) if network else 'Нет данных. Включите сетевые проверки.']
    return [title,'',*(engine.table(rows,fields).splitlines() if rows else ['Нет данных: проверка не выполнялась или нет подходящих адресов.'])]
