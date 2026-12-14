"""Автономные HTML-графики: никакого JS, CDN или сетевой подгрузки."""
import html
import math
from collections import defaultdict


def esc(value):return html.escape(str(value),quote=True)


def timeline(rows):
    groups=defaultdict(list)
    for row in reversed(rows):groups[(row['agent'],row['profile'],row['domain'])].append(row)
    out=['<section><h2>Доля положительных DNS-ответов</h2><p>Отдельно по агенту, профилю и домену; время получения UTC. Равные интервалы на оси обозначают последовательные запуски, а не равное время.</p>']
    if not groups:out.append('<p>Нет измерений.</p>')
    for label,items in list(groups.items())[:12]:
        out.append('<h3>'+esc(' / '.join(label))+'</h3>')
        # Разрывы для запусков без DNS-запросов, без подстановки нуля.
        segments=[];segment=[];points=[]
        for i,r in enumerate(items):
            if type(r['queries']) is not int or type(r['successful']) is not int or not 0<r['queries']<=100000 or not 0<=r['successful']<=r['queries']:
                if segment:segments.append(segment);segment=[]
                continue
            x=20+560*i/max(1,len(items)-1);y=110-90*r['successful']/r['queries'];segment.append((x,y));points.append((x,y,r))
        if segment:segments.append(segment)
        out.append('<svg viewBox="0 0 600 128" role="img" aria-label="Доля положительных ответов" style="width:100%;max-height:180px">')
        for y,label in [(20,'100%'),(65,'50%'),(110,'0%')]:out.append(f'<path d="M20 {y} H580" stroke="#53687c" stroke-dasharray="3 4"/><text x="21" y="{y-3}" font-size="10" fill="#a6e5f3">{label}</text>')
        for seg in segments:out.append('<polyline fill="none" stroke="#5dcbb5" stroke-width="2" points="'+' '.join(f'{x:.2f},{y:.2f}' for x,y in seg)+'"/>')
        for x,y,r in points:out.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="3" fill="#5dcbb5"><title>{esc(r["received"])}: {r["successful"]}/{r["queries"]}</title></circle>')
        out.append('</svg>')
    if len(groups)>12:out.append('<p>Показано 12 групп. Уточните фильтр.</p>')
    return ''.join(out)+'</section>'


def matrix_html(matrix):
    agents=[x['agent'] for x in matrix['Agents']];out=['<section><p>'+esc(matrix['Note'])+'</p><table><thead><tr><th>DNS / тип / транспорт</th>']
    out.extend('<th>'+esc(a)+'</th>' for a in agents);out.append('<th>Сравнение</th></tr></thead><tbody>')
    for row in matrix['Rows'][:250]:
        out.append('<tr><td>'+esc(f"{row['DNS']}:{row['Port']} / {row['Type']} / {row['Transport']}")+'</td>')
        for agent in agents:
            val=row['Agents'].get(agent);out.append('<td>'+esc('—' if val is None else val[0]+' '+', '.join(val[1]))+'</td>')
        out.append('<td>'+esc(row['Status'])+'</td></tr>')
    out.append('</tbody></table><p>До 250 строк. Полные данные доступны через JSON API.</p></section>');return ''.join(out)
