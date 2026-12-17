"""Визуализация наблюдаемых переходов; без геолокации и предположений о линиях связи."""
import html
from route_history import hops


STATUSES = {'OK':'Команда завершилась успешно','PARTIAL':'Частичные наблюдения','ERROR':'Ошибка диагностики','UNAVAILABLE':'Инструмент недоступен','UNSUPPORTED':'Режим не поддерживается'}


def status_label(route):
    if 'Status' not in route:return 'Статус не записан'
    value=route['Status']
    return STATUSES.get(value,'Неизвестный статус') if isinstance(value,str) else 'Неизвестный статус'


def graph(report):
    if not isinstance(report, dict):
        return []
    network = report.get('Network')
    if not isinstance(network, dict):
        return []
    values = network.get('Routes')
    if not isinstance(values, list):
        return []
    return [{'IP': r['IP'], 'Tool': r['Tool'], 'StatusLabel': status_label(r), 'Hops': hops(r)} for r in values[:16] if isinstance(r, dict) and isinstance(r.get('IP'), str) and 0 < len(r['IP']) <= 128 and isinstance(r.get('Tool'), str) and 0 < len(r['Tool']) <= 64]


def page(report):
    e = lambda value: html.escape(str(value), quote=True)
    parts = ['<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}details{background:#1b293c;padding:1rem;margin:.7rem 0}li{margin:.5rem 0;padding:.4rem;border-left:2px solid #8ddce9}small{color:#acbdcd}</style><a href="/">← История</a><h1>Наблюдаемые маршруты</h1><p>Порядок TTL, не карта физической сети. Неответивший узел не доказывает потерю пакетов.</p>']
    routes = graph(report)
    for route in routes:
        parts.append('<details open><summary>'+e(route['IP'])+' · '+e(route['Tool'])+'</summary><p>'+e(route['StatusLabel'])+'</p><ol>')
        for hop in route['Hops']:
            times = ', '.join(str(v) for v in hop['RTT_ms'])
            loss = hop['Loss_pct']
            metrics = times+' мс' if times else 'RTT неизвестен'
            if loss is not None:metrics += ' · MTR: без ответа '+str(loss)+'%'
            parts.append('<li value="'+str(hop['Hop'])+'">'+e(', '.join(hop['IPs']) or 'Не наблюдался')+' <small>'+e(metrics)+'</small></li>')
        if not route['Hops']:
            parts.append('</ol><p>Нет разбираемых наблюдений переходов.</p></details>')
        else:
            parts.append('</ol></details>')
    if not routes:parts.append('<p>Нет сохранённых трассировок.</p>')
    return ''.join(parts)+'</html>'
