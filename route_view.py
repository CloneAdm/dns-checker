"""Визуализация наблюдаемых переходов; без геолокации и предположений о линиях связи."""
import html
from route_history import hops,index_routes


def graph(report):
    indexed,_,_,_=index_routes(report,limit=16)
    return [{'IP':key[0],'Tool':key[1],'Hops':hops(row)} for key,row in sorted(indexed.items())]


def page(report):
    e = lambda value: html.escape(str(value), quote=True)
    parts = ['<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}details{background:#1b293c;padding:1rem;margin:.7rem 0}li{margin:.5rem 0;padding:.4rem;border-left:2px solid #8ddce9}small{color:#acbdcd}</style><a href="/">← История</a><h1>Наблюдаемые маршруты</h1><p>Порядок TTL, не карта физической сети. Неответивший узел не доказывает потерю пакетов.</p>']
    routes=graph(report)
    for route in routes:
        parts.append('<details open><summary>'+e(route['IP'])+' · '+e(route['Tool'])+'</summary><ol>')
        if not route['Hops']:parts.append('<p>Нет пригодных наблюдений переходов.</p>')
        for hop in route['Hops']:
            times = ', '.join(str(v) for v in hop['RTT_ms'])
            loss=hop['Loss_pct'];metrics=(times+' мс' if times else 'RTT неизвестен')+(' · потери ответов '+str(loss)+'%' if loss is not None else '')
            parts.append('<li value="'+str(hop['Hop'])+'">'+e(', '.join(hop['IPs']) or 'Не наблюдался')+' <small>'+e(metrics)+'</small></li>')
        parts.append('</ol></details>')
    if not routes:parts.append('<p>Нет однозначных сохранённых трассировок.</p>')
    _,ambiguous,ignored,truncated=index_routes(report,limit=16)
    if ambiguous or ignored or truncated:parts.append('<p>Неполная выборка: неоднозначные или повреждённые маршруты исключены, максимум 16 записей.</p>')
    return ''.join(parts)+'</html>'
