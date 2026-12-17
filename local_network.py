"""Снимок локальной сети: только чтение системных интерфейсов, DNS и маршрутов."""
import platform
import subprocess
from route_inventory import linux as gateways_linux, windows as gateways_windows, macos as gateways_macos


def inventory(system=None, runner=subprocess.run):
    from network_tools import interfaces
    import dns.resolver
    system=system or platform.system();routes=[];errors=[]
    def invoke(args):
        p=runner(args,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=8,check=True)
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
        try:routes.extend(parse(invoke(cmd)))
        except (OSError,ValueError,TypeError,KeyError,AttributeError,subprocess.SubprocessError) as exc:errors.append(type(exc).__name__+' ('+cmd[0]+')')
    try:servers=[str(x) for x in dns.resolver.Resolver().nameservers]
    except Exception as exc:servers=[];errors.append('DNS: '+type(exc).__name__)
    return {'Interfaces':interfaces(),'DefaultRoutes':routes,'SystemDNS':servers,'Errors':errors,'Status':'PARTIAL' if errors else 'OK','Note':'Локальные параметры. Не WAN роутера, не проверка DNS-утечки и не доказательство выбранного маршрута.'}
