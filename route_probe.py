"""Validate route diagnostics before invoking platform-specific commands."""
import ipaddress
import os
import subprocess
from cancellation import checkpoint
from route_history import ROUTE_OUTPUT_LIMIT


def check(cfg,address,source_for,which,run,os_name,platform,parse_hops):
    checkpoint()
    result={'IP':address}
    tool=None
    try:
        if not isinstance(address,str):raise ValueError('Invalid route IP')
        target=ipaddress.ip_address(address)
        if getattr(target,'scope_id',None) is not None:raise ValueError('Scoped route IP not supported')
        for key,low,high in (('RouteHops',1,64),('NetworkTimeout',1,30),('RouteBudget',1,180),('RouteCycles',1,10)):
            value=cfg.get(key)
            if type(value) is not int or not low<=value<=high:raise ValueError('Invalid '+key)
        mode=cfg.get('RouteMode')
        if mode not in ('MTR','Traceroute'):raise ValueError('Invalid route mode')
        hops=cfg['RouteHops'];timeout=cfg['NetworkTimeout'];source=None
        if cfg.get('Interface'):
            source=source_for(cfg['Interface'],target.version)
            if not isinstance(source,str):raise ValueError('Source address unavailable')
            ip=ipaddress.ip_address(source)
            if ip.version!=target.version or ip.is_unspecified or getattr(ip,'scope_id',None) is not None:raise ValueError('Invalid route source address')
        checkpoint()
        flag='-4' if target.version==4 else '-6'
        if mode=='MTR':
            tool='mtr';exe=which(tool)
            if not exe:return dict(IP=address,Tool=tool,Status='UNAVAILABLE',Detail='Установите MTR или выберите Traceroute.')
            args=[exe,'--report','--json','--no-dns','--report-cycles',str(cfg['RouteCycles']),'--max-ttl',str(hops),flag]
            if source:args+=['--address',source]
        elif os_name=='nt' and (exe:=which('tracert')):
            tool='tracert'
            if source and target.version==4:return dict(IP=address,Tool=tool,Status='UNSUPPORTED',Detail='tracert Windows не поддерживает привязку IPv4.')
            args=[exe,'-d','-h',str(hops),'-w',str(timeout*1000),flag]
            if source:args+=['-S',source]
        else:
            tool='traceroute6' if platform=='darwin' and target.version==6 else 'traceroute'
            exe=which(tool)
            if not exe:return dict(IP=address,Tool=tool,Status='UNAVAILABLE',Detail='Установите traceroute или mtr.')
            args=[exe,'-n','-m',str(hops),'-q','1','-w',str(timeout)]
            if platform!='darwin':args+=[flag]
            if source:args+=['-s',source]
        checkpoint()
        p=run(args+[str(target)],capture_output=True,text=True,errors='replace',timeout=cfg['RouteBudget'],env={**os.environ,'LC_ALL':'C'})
        checkpoint()
        result.update(Status='OK' if p.returncode==0 else 'ERROR',Tool=tool,ExitCode=p.returncode,Output=(p.stdout+'\n'+p.stderr)[-20000:])
        limited=getattr(p,'output_limited',False)
        result['StructuredOutput']=p.stdout if not limited and len(p.stdout)<=ROUTE_OUTPUT_LIMIT else None
        if limited:
            result.update(Status='PARTIAL',Detail='Route process output exceeded capture budget')
        elif result['StructuredOutput'] is None and p.returncode==0:
            result.update(Status='PARTIAL',Detail=f'{tool} output exceeds parsing budget')
        result['Hops']=parse_hops(result)
        if result['Status']=='OK' and not result['Hops']:
            result.update(Status='PARTIAL',Detail=f'{tool} returned no parseable hops')
        checkpoint()
        return result
    except (OSError,subprocess.SubprocessError,ValueError) as exc:
        checkpoint()
        failure=dict(IP=address,Status='ERROR',Error=str(exc)[:400])
        if tool is not None:failure['Tool']=tool
        return failure
