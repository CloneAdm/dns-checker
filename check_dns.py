#!/usr/bin/env python3
"""Linux DNS/DDNS checker. Uses dig and iputils ping; config is JSON."""
import argparse
import collections
import csv
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
GROUPS = ('All', 'RU', 'Global', 'ISP', 'System', 'Custom')
FIELDS = ('Group','Provider','DNS','Type','IP','TTL','Status','DNS_ms','CNAME',
          'Ping','RTT_ms','Loss_pct','Received','PingDetail','Error','ErrorId')
COLORS = {'OK': '32', 'PARTIAL': '33', 'SKIP': '90', 'NO_RECORDS': '33', 'NXDOMAIN': '33'}

def color(text, code):
    return f'\033[{code}m{text}\033[0m' if sys.stdout.isatty() and 'NO_COLOR' not in os.environ else text

def section(title):
    print('\n' + color('=' * 72 + '\n  ' + title + '\n' + '=' * 72, '36'), flush=True)

def progress(i, n):
    fill = 20 * i // n
    return f"[{'#'*fill}{'.'*(20-fill)}] {i:2}/{n:<2}"

def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, epilog='CLI options override JSON settings. Relative report paths are relative to the project.')
    p.add_argument('hostname', nargs='?', help='hostname (alternative to --domain)')
    p.add_argument('--config', type=Path, help='config.local.json if present, otherwise config.json')
    p.add_argument('--domain')
    p.add_argument('--group', choices=GROUPS)
    p.add_argument('--type', choices=('A','AAAA','Both'))
    p.add_argument('--server', action='append', help='additional IP(s), comma-separated; repeatable')
    p.add_argument('--count', type=int, help='ICMP requests per unique IP')
    p.add_argument('--timeout-ms', type=int, help='ICMP timeout per request')
    p.add_argument('--dns-timeout', type=int, help='dig timeout in seconds (Linux only)')
    p.add_argument('--dns-tries', type=int, help='dig attempts (Linux only)')
    for flag, dest in [('tcp-only','TcpOnly'),('no-ping','NoPing'),('no-save','NoSave')]:
        p.add_argument('--'+flag, dest=dest, action='store_true', default=None)
    p.add_argument('--output-dir')
    p.add_argument('--list', action='store_true', help='list selected resolvers, without network requests')
    a = p.parse_args(argv)
    path = a.config or (ROOT/'config.local.json' if (ROOT/'config.local.json').exists() else ROOT/'config.json')
    try:
        cfg = json.loads(path.read_text(encoding='utf-8-sig'))
        for name,key in [('domain','Domain'),('group','Group'),('type','Type'),('server','Server'),('count','Count'),('timeout_ms','TimeoutMs'),('dns_timeout','DnsTimeoutSeconds'),('dns_tries','DnsTries'),('output_dir','OutputDir'),('TcpOnly','TcpOnly'),('NoPing','NoPing'),('NoSave','NoSave')]:
            value = getattr(a,name)
            if value is not None: cfg[key] = value
        if a.hostname and a.domain: raise ValueError('use hostname or --domain, not both')
        if a.hostname: cfg['Domain'] = a.hostname
        if cfg['Group'] not in GROUPS or cfg['Type'] not in ('A','AAAA','Both'): raise ValueError('invalid Group or Type')
        for key,lo,hi in [('Count',1,20),('TimeoutMs',100,15000),('DnsTimeoutSeconds',1,30),('DnsTries',1,5)]:
            if type(cfg[key]) is not int or not lo <= cfg[key] <= hi: raise ValueError(f'{key} must be integer {lo}..{hi}')
        for key in ('TcpOnly','NoPing','NoSave'):
            if type(cfg[key]) is not bool: raise ValueError(f'{key} must be boolean')
        domain = cfg['Domain'].strip().rstrip('.')
        if len(domain)>253 or not all(re.fullmatch(r'[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?', x) for x in domain.split('.')): raise ValueError('invalid hostname (use ASCII/punycode, no URL)')
        cfg['Domain'] = domain
        if not cfg['OutputDir']: raise ValueError('empty OutputDir')
        chosen=[]
        for r in cfg['Resolvers']:
            if not r['Name'] or r['Group'] not in GROUPS[1:]: raise ValueError('invalid resolver entry')
            if r['DNS'] != 'SYSTEM': ipaddress.ip_address(r['DNS'])
            if cfg['Group']=='All' or r['Group']==cfg['Group']: chosen.append(r)
        for item in cfg['Server']:
            for raw in item.split(','):
                ip = str(ipaddress.ip_address(raw.strip()))
                if not any(r['DNS']==ip for r in chosen): chosen.append(dict(Name='Custom '+ip,DNS=ip,Group='Custom'))
        if not chosen: raise ValueError('no resolvers selected; use --server for Custom')
        return cfg,chosen,a.list
    except (OSError,ValueError,KeyError,TypeError,AttributeError) as e: p.error(str(e))

def run(args, timeout):
    return subprocess.run(args, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout, env={**os.environ,'LC_ALL':'C'})

def parse_dig(text, kind):
    match = re.search(r'\bstatus:\s*([A-Z0-9]+)',text)
    status = match.group(1) if match else 'ERROR'
    records, aliases = {}, []
    in_answer=False
    for line in text.splitlines():
        if line.startswith(';; ANSWER SECTION:'): in_answer=True; continue
        if line.startswith(';;') or not line.strip(): in_answer=False; continue
        if not in_answer: continue
        parts=line.split()
        if len(parts)<5 or parts[2]!='IN': continue
        if parts[3]=='CNAME': aliases.append(parts[4]); continue
        if parts[3]!=kind: continue
        try: records[str(ipaddress.ip_address(parts[4]))]=int(parts[1])
        except ValueError: continue
    if status=='NOERROR': status='OK' if records else 'NO_RECORDS'
    return status, records, ' -> '.join(aliases)

def query(cfg,r,kind):
    start=time.monotonic(); records={}; aliases=''; detail=''
    args=['dig','-r']+(['@'+r['DNS']] if r['DNS']!='SYSTEM' else [])+[cfg['Domain']+'.',kind,'+noall','+comments','+answer',f"+time={cfg['DnsTimeoutSeconds']}",f"+tries={cfg['DnsTries']}"]
    if cfg['TcpOnly']: args+=['+tcp']
    try:
        proc=run(args, cfg['DnsTimeoutSeconds']*cfg['DnsTries']*3+5)
        status,records,aliases=parse_dig(proc.stdout,kind)
        if status=='ERROR' and re.search(r'timed out|timeout',proc.stdout+proc.stderr,re.I): status='TIMEOUT'
        if status!='OK': detail=(proc.stderr.strip() or proc.stdout.strip() or status)[:2000]
    except subprocess.TimeoutExpired: status='TIMEOUT'; detail='dig process deadline exceeded'
    except OSError as e: status='ERROR'; detail=str(e)
    base=dict(Group=r['Group'],Provider=r['Name'],DNS=r['DNS'],Type=kind,Status=status,DNS_ms=round((time.monotonic()-start)*1000,1),CNAME=aliases,Error=detail,ErrorId='')
    q=dict(base,IPs=', '.join(records))
    rows=[dict(base,IP=ip,TTL=ttl,Ping='SKIP',RTT_ms=None,Loss_pct=None,Received=None,PingDetail='') for ip,ttl in (records.items() if records else [(None,None)])]
    return q,rows

def ping_ip(cfg,ip):
    n=cfg['Count']; timeout=cfg['TimeoutMs']/1000
    try:
        proc=run(['ping','-n','-4' if ':' not in ip else '-6','-c',str(n),'-W',str(timeout),ip],n*(timeout+1)+5)
        out=proc.stdout+'\n'+proc.stderr
        m=re.search(r'(\d+) packets transmitted,\s*(\d+) (?:packets )?received',out)
        rtt=re.search(r'=\s*[\d.]+/([\d.]+)/[\d.]+/[\d.]+\s*ms',out)
        if not m: raise ValueError(out.strip() or 'No ping statistics')
        sent,received=map(int,m.groups()); status='OK' if received==n else 'PARTIAL' if received else 'FAIL'
        if proc.returncode not in (0,1) or sent!=n: status='ERROR'
        return dict(Ping=status,RTT_ms=round(float(rtt[1]),1) if rtt else None,Loss_pct=round(100*(sent-received)/sent,1) if sent else None,Received=received,PingDetail=out.strip()[-2000:])
    except (OSError,ValueError,subprocess.TimeoutExpired) as e:
        return dict(Ping='ERROR',RTT_ms=None,Loss_pct=None,Received=None,PingDetail=str(e))

def table(rows, fields):
    def fmt(value): return '-' if value is None else str(value)
    widths=[max(len(f),*(len(fmt(r.get(f))) for r in rows)) if rows else len(f) for f in fields]
    return '\n'.join(['  '.join(f.ljust(w) for f,w in zip(fields,widths)), '  '.join('-'*w for w in widths)]+['  '.join(fmt(r.get(f)).ljust(w) for f,w in zip(fields,widths)) for r in rows])

def main(argv=None):
    cfg,servers,list_only=parse_args(argv)
    section('DNS CHECKER 3.0 | DNS / DDNS / ICMP')
    if list_only:
        print(table(servers,('Group','Name','DNS'))); print(f'Total: {len(servers)}'); return 0
    for tool in ['dig']+([] if cfg['NoPing'] else ['ping']):
        if not shutil.which(tool): print(f'Missing dependency: {tool}. See README.',file=sys.stderr); return 2
    start=time.monotonic(); started=dt.datetime.now().astimezone().isoformat()
    kinds=('A','AAAA') if cfg['Type']=='Both' else (cfg['Type'],)
    jobs=[(r,k) for r in servers for k in kinds]; queries=[]; rows=[]
    print(f"Domain: {cfg['Domain']} | Resolvers: {len(servers)} | Type: {cfg['Type']}")
    if any(r['Group']=='ISP' for r in servers): print(color('ISP resolvers may be restricted to subscribers.', '33'))
    section('PHASE 1 / DNS RESOLUTION')
    for i,(r,k) in enumerate(jobs,1):
        q,rr=query(cfg,r,k); queries.append(q); rows.extend(rr)
        status=q['Status']; print(f"{progress(i,len(jobs))} {r['Name']:<20} {k:<4} {color(status.ljust(12),COLORS.get(status,'31'))} {q['DNS_ms']:8.1f} ms  {q['IPs'] or '-'}",flush=True)
    ips=list(dict.fromkeys(r['IP'] for r in rows if r['IP'])); cache={}
    if not cfg['NoPing'] and ips:
        section('PHASE 2 / PING UNIQUE IPs')
        for i,ip in enumerate(ips,1):
            result=ping_ip(cfg,ip); cache[ip]=result
            print(f"{progress(i,len(ips))} {ip:<39} {color(result['Ping'],COLORS.get(result['Ping'],'31'))} | RTT {result['RTT_ms']} ms | loss {result['Loss_pct']}%",flush=True)
        for r in rows:
            if r['IP'] in cache: r.update(cache[r['IP']])
    section('RESULTS'); fields=('Group','Provider','DNS','Type','IP','TTL','Status','DNS_ms','Ping','RTT_ms','Loss_pct'); print(table(rows,fields))
    unique=[]
    for ip in ips:
        matching=[r for r in rows if r['IP']==ip]; first=matching[0]
        unique.append(dict(IP=ip,Resolvers=len({r['DNS'] for r in matching}),Ping=first['Ping'],RTT_ms=first['RTT_ms'],Loss_pct=first['Loss_pct'],Providers=', '.join(dict.fromkeys(r['Provider'] for r in matching))))
    unique.sort(key=lambda r:-r['Resolvers']); ranking=sorted((q for q in queries if q['Status']=='OK'),key=lambda q:q['DNS_ms'])[:10]
    section('UNIQUE IPs'); print(table(unique,('IP','Resolvers','Ping','RTT_ms','Loss_pct','Providers')))
    section('FASTEST SUCCESSFUL DNS QUERIES'); print(table(ranking,('Group','Provider','DNS','Type','DNS_ms')))
    ok=sum(q['Status']=='OK' for q in queries)
    summary=dict(Domain=cfg['Domain'],Group=cfg['Group'],Type=cfg['Type'],Transport='TCP only' if cfg['TcpOnly'] else 'Default (TCP fallback possible)',Started=started,Resolvers=len(servers),Queries=len(jobs),Successful=ok,Other=len(jobs)-ok,UniqueIPs=len(ips),PingEnabled=not cfg['NoPing'],RespondingIPs=sum(x['Ping'] in ('OK','PARTIAL') for x in unique),ElapsedSeconds=round(time.monotonic()-start,2))
    section('SUMMARY'); print('\n'.join(f'  {k}: {v}' for k,v in summary.items())); print('  DNS status counts:',dict(collections.Counter(q['Status'] for q in queries))); print(color('ICMP FAIL does not prove service unavailability.', '33'))
    if not cfg['NoSave']:
        directory=ROOT/Path(cfg['OutputDir']); directory.mkdir(parents=True,exist_ok=True)
        base=directory/('dns-results-'+dt.datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
        base.with_suffix('.json').write_text(json.dumps(dict(Summary=summary,Queries=queries,Results=rows,UniqueIPs=unique,Ranking=ranking),ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        with base.with_suffix('.csv').open('w',encoding='utf-8-sig',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=FIELDS); writer.writeheader(); writer.writerows(rows)
        base.with_suffix('.txt').write_text(str(summary)+'\n\n'+table(rows,fields)+'\n\n'+table(queries,('Provider','DNS','Type','Status','DNS_ms','IPs','Error'))+'\n\n'+table(unique,('IP','Resolvers','Ping','RTT_ms','Loss_pct','Providers'))+'\n\n'+table(ranking,('Provider','DNS','Type','DNS_ms'))+'\n',encoding='utf-8')
        print(f'\nReports saved: {base}.[txt,csv,json]')
    return 0

if __name__=='__main__':
    raise SystemExit(main())
