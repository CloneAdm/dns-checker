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
    addresses = sorted({str(ipaddress.ip_address(ip)) for row in rows if row['Status'] == 'OK' for ip in row['Records']}, key=lambda a: (ipaddress.ip_address(a).version, int(ipaddress.ip_address(a))))
    selected = addresses[:min(4, cfg['NetworkMaxIPs'])]
    result = {'SelectedIPs': selected, 'TotalIPs': len(addresses)}
    with cancellation.scope(stop):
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
