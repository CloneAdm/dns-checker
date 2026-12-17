"""Снимок локальной сети: только чтение системных интерфейсов, DNS и маршрутов."""
import platform
import subprocess
from cancellation import checkpoint, Cancelled
from network_snapshot import validate_network
from route_inventory import linux as gateways_linux, windows as gateways_windows, macos as gateways_macos


def run_inventory(args, *, capture_output, text, encoding, errors, timeout, check):
    import os
    from route_process import run
    result=run(args,capture_output=capture_output,text=text,encoding=encoding,errors=errors,timeout=timeout,env=os.environ.copy())
    if result.output_limited:raise ValueError('Inventory command exceeded capture budget')
    if check:result.check_returncode()
    return result


def inventory(system=None, runner=run_inventory, *, interface_reader=None, resolver_factory=None):
    checkpoint()
    if interface_reader is None:
        from network_tools import interfaces
        interface_reader=interfaces
    if resolver_factory is None:
        import dns.resolver
        resolver_factory=dns.resolver.Resolver
    system=system or platform.system();routes=[];errors=[]
    def invoke(args):
        checkpoint()
        p=runner(args,capture_output=True,text=True,encoding='utf-8',errors='strict',timeout=8,check=True)
        checkpoint()
        if not isinstance(p.stdout,str):raise ValueError('Invalid inventory command output')
        return p.stdout.removeprefix('\uFEFF')
    if system=='Linux':
        commands=[(['ip','-j','-'+str(family),'route','show','default'],lambda raw,f=family:gateways_linux(raw,f)) for family in (4,6)]
    elif system=='Windows':
        ps='[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference="Stop"; $routes=@(Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -in @("0.0.0.0/0","::/0") } | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric); ConvertTo-Json -InputObject $routes -Compress'
        commands=[(['powershell.exe','-NoProfile','-NonInteractive','-Command',ps],gateways_windows)]
    elif system=='Darwin':
        commands=[(['route','-n','get','-inet'+('6' if f==6 else ''),'default'],lambda raw,f=f:gateways_macos(raw,f)) for f in (4,6)]
    else:commands=[];errors.append('ОС не поддерживается для чтения маршрутов')
    for cmd,parse in commands:
        checkpoint()
        try:
            parsed=parse(invoke(cmd))
            validate_network({'Interfaces':[],'DefaultRoutes':parsed,'SystemDNS':[]})
            routes.extend(parsed)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,subprocess.SubprocessError) as exc:
            errors.append(type(exc).__name__+' ('+cmd[0]+')')
    checkpoint()
    try:
        servers=[str(x) for x in resolver_factory().nameservers]
        validate_network({'Interfaces':[],'DefaultRoutes':[],'SystemDNS':servers})
    except Cancelled:
        raise
    except Exception as exc:
        servers=[];errors.append('DNS: '+type(exc).__name__)
    checkpoint()
    try:
        interface_rows=interface_reader()
        validate_network({'Interfaces':interface_rows,'DefaultRoutes':[],'SystemDNS':[]})
    except Cancelled:
        raise
    except Exception as exc:
        interface_rows=[];errors.append('Interfaces: '+type(exc).__name__)
    checkpoint()
    return {'Interfaces':interface_rows,'DefaultRoutes':routes,'SystemDNS':servers,'Errors':errors,'Status':'PARTIAL' if errors else 'OK','Note':'Локальные параметры. Не WAN роутера, не проверка DNS-утечки и не доказательство выбранного маршрута.'}
