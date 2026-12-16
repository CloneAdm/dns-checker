"""Снимок локальной сети: только чтение системных интерфейсов, DNS и маршрутов."""
import ipaddress
import json
import platform
import shutil
import subprocess


def gateways_linux(raw,family):
    from cancellation import checkpoint
    checkpoint()
    if type(family) is not int or family not in (4,6):raise ValueError('Семейство маршрута')
    from strict_json import loads
    data=loads(raw)
    if not isinstance(data,list) or any(not isinstance(row,dict) for row in data):raise ValueError('Некорректный JSON маршрутов')
    out=[]
    if len(data)>128:raise ValueError('Слишком много маршрутов')
    for row in data:
        checkpoint()
        if row.get('dst')!='default':continue
        gw=row.get('gateway'); dev=row.get('dev','')
        if gw is not None:
            if not isinstance(gw,str):raise ValueError('Некорректный шлюз')
            addr=ipaddress.ip_address(gw.split('%')[0])
            if addr.version!=family:raise ValueError('Некорректное семейство шлюза')
            gw=None if addr.is_unspecified else str(addr)
        out.append({'Family':family,'Gateway':gw,'Interface':dev,'Metric':row.get('metric'),'Table':row.get('table','main')})
    return out


def gateways_windows(raw):
    from cancellation import checkpoint
    checkpoint()
    from strict_json import loads
    data=loads(raw or '[]');data=[data] if isinstance(data,dict) else data
    if not isinstance(data,list) or any(not isinstance(row,dict) for row in data):raise ValueError('Некорректный JSON маршрутов')
    out=[]
    if len(data)>128:raise ValueError('Слишком много маршрутов')
    for row in data:
        checkpoint()
        if row.get('DestinationPrefix') not in ('0.0.0.0/0','::/0'):continue
        family=4 if row['DestinationPrefix']=='0.0.0.0/0' else 6
        gw=ipaddress.ip_address(row['NextHop'].split('%')[0]);
        if gw.version!=family:raise ValueError('Некорректное семейство шлюза')
        out.append({'Family':family,'Gateway':None if gw.is_unspecified else str(gw),'Interface':row.get('InterfaceAlias'),'Metric':row.get('RouteMetric')})
    return out


def gateways_macos(raw,family):
    from cancellation import checkpoint
    checkpoint()
    if type(family) is not int or family not in (4,6):raise ValueError('Семейство маршрута')
    fields={}
    for line in raw.splitlines():
        checkpoint()
        if ':' not in line:continue
        key,value=(v.strip() for v in line.split(':',1))
        if key in ('interface','gateway') and key in fields:raise ValueError('Неоднозначный маршрут')
        fields[key]=value
    if not fields.get('interface'):return []
    gw=fields.get('gateway')
    try:gw=str(ipaddress.ip_address(gw.split('%')[0])) if gw else None
    except ValueError:gw=None  # link#N — маршрут без IP шлюза
    if gw is not None and ipaddress.ip_address(gw).version!=family:raise ValueError('Некорректное семейство шлюза')
    return [{'Family':family,'Gateway':gw,'Interface':fields['interface'],'Metric':None}]


def inventory(system=None, runner=subprocess.run):
    from cancellation import checkpoint,Cancelled
    checkpoint()
    from network_tools import interfaces
    import dns.resolver
    system=system or platform.system();routes=[];errors=[]
    def invoke(args):
        p=runner(args,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=8,check=True)
        if not isinstance(p.stdout,str) or len(p.stdout)>1_000_000:raise ValueError('Слишком большой вывод маршрутов')
        return p.stdout
    if system=='Linux':
        commands=[(['ip','-j','-'+str(family),'route','show','default'],lambda raw,f=family:gateways_linux(raw,f)) for family in (4,6)]
    elif system=='Windows':
        ps='[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; @(Get-NetRoute -DestinationPrefix "0.0.0.0/0","::/0" -ErrorAction SilentlyContinue | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric) | ConvertTo-Json -Compress'
        commands=[(['powershell.exe','-NoProfile','-NonInteractive','-Command',ps],gateways_windows)]
    elif system=='Darwin':
        commands=[(['route','-n','get','-inet'+('6' if f==6 else ''),'default'],lambda raw,f=f:gateways_macos(raw,f)) for f in (4,6)]
    else:commands=[];errors.append('ОС не поддерживается для чтения маршрутов')
    for cmd,parse in commands:
        checkpoint()
        try:
            parsed=parse(invoke(cmd))
            from network_snapshot import validate_network
            validate_network({'Interfaces':[],'DefaultRoutes':parsed,'SystemDNS':[]})
            routes.extend(parsed)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,subprocess.SubprocessError) as exc:errors.append(type(exc).__name__+' ('+cmd[0]+')')
    checkpoint()
    try:
        servers=[]
        for value in dns.resolver.Resolver().nameservers:
            checkpoint()
            try:address=str(ipaddress.ip_address(str(value)))
            except ValueError:errors.append('DNS: некорректный IP');continue
            if address not in servers:servers.append(address)
            if len(servers)>=1000:errors.append('DNS: лимит выборки');break
    except Cancelled:raise
    except Exception as exc:servers=[];errors.append('DNS: '+type(exc).__name__)
    checkpoint()
    try:
        addresses=interfaces()
        from network_snapshot import validate_network
        validate_network({'Interfaces':addresses,'DefaultRoutes':[],'SystemDNS':[]})
    except Cancelled:raise
    except Exception as exc:addresses=[];errors.append('Interfaces: '+type(exc).__name__)
    checkpoint()
    return {'Interfaces':addresses,'DefaultRoutes':routes,'SystemDNS':servers,'Errors':errors,'Status':'PARTIAL' if errors else 'OK','Note':'Локальные параметры. Не WAN роутера, не проверка DNS-утечки и не доказательство выбранного маршрута.'}
