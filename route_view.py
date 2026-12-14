"""Визуализация наблюдаемых переходов; без геолокации и предположений о линиях связи."""
import html
from route_history import hops


def graph(report):
    values = report.get('Network', {}).get('Routes', [])
    if not isinstance(values, list):
        return []
    return [{'IP': r['IP'], 'Tool': r['Tool'], 'Hops': hops(r)} for r in values[:16] if isinstance(r, dict) and isinstance(r.get('IP'), str) and isinstance(r.get('Tool'), str)]


def page(report):
    e = lambda value: html.escape(str(value), quote=True)
    parts = ['<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}details{background:#1b293c;padding:1rem;margin:.7rem 0}li{margin:.5rem 0;padding:.4rem;border-left:2px solid #8ddce9}small{color:#acbdcd}</style><a href="/">← История</a><h1>Наблюдаемые маршруты</h1><p>Порядок TTL, не карта физической сети. Неответивший узел не доказывает потерю пакетов.</p>']
    for route in graph(report):
        parts.append('<details open><summary>'+e(route['IP'])+' · '+e(route['Tool'])+'</summary><ol>')
        for hop in route['Hops']:
            times = ', '.join(str(v) for v in hop['RTT_ms'])
            parts.append('<li value="'+str(hop['Hop'])+'">'+e(', '.join(hop['IPs']) or 'Не наблюдался')+' <small>'+e(times+' мс' if times else 'RTT неизвестен')+'</small></li>')
        parts.append('</ol></details>')
    if not graph(report):parts.append('<p>Нет сохранённых трассировок.</p>')
    return ''.join(parts)+'</html>'
