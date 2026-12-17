"""Дополнительные проверки задач: только явные флаги и ограниченные IP/порты."""
import ipaddress
import cancellation


def validate(job):
    result = {}
    for key in ('icmp', 'http', 'notify', 'collector'):
        if key in job:
            if type(job[key]) is not bool:
                raise ValueError(key + ': требуется true или false')
            result[key] = job[key]
    if 'ports' in job:
        ports = job['ports']
        if not isinstance(ports, list) or len(ports) > 8 or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
            raise ValueError('ports: до 8 портов 1–65535')
        result['ports'] = sorted(set(ports))
    return result


def measure(cfg, engine, job, rows, stop=None):
    import network_tools
    with cancellation.scope(stop):
        cancellation.checkpoint()
        job={**job,**validate(job)}
        if type(cfg.get('NetworkMaxIPs')) is not int or cfg['NetworkMaxIPs']<1:raise ValueError('Некорректный лимит сетевых IP')
        observed=set()
        for index,row in enumerate(rows):
            cancellation.checkpoint()
            if index>=10000:raise ValueError('Слишком много DNS-измерений')
            if row['Status']!='OK':continue
            if not isinstance(row['Records'],dict) or len(row['Records'])>4096:raise ValueError('Некорректные DNS-записи')
            for ip in row['Records']:
                cancellation.checkpoint()
                observed.add(str(ipaddress.ip_address(ip)))
        cancellation.checkpoint()
        addresses=sorted(observed,key=lambda a:(ipaddress.ip_address(a).version,int(ipaddress.ip_address(a))))
        selected=addresses[:min(4,cfg['NetworkMaxIPs'])]
        result={'SelectedIPs':selected,'TotalIPs':len(addresses)}
        if job.get('icmp'):
            result['ICMP'] = []
            for ip in selected:
                cancellation.checkpoint()
                result['ICMP'].append({'IP': ip, **engine.ping_ip(cfg, ip)})
        if job.get('ports'):
            result['TCP'] = []
            for ip in selected:
                for port in job['ports']:
                    cancellation.checkpoint()
                    result['TCP'].append(engine.tcp_check(cfg, ip, port))
        if job.get('http'):
            cancellation.checkpoint()
            result['HTTP'] = [network_tools.web_check(cfg, 'https://' + job['domain'])]
        cancellation.checkpoint()
    return result
