"""Команды истории и локального сервера, независимые от основного CLI."""
import argparse
import json
import sys
from pathlib import Path
import observability as obs


def main(argv):
    command=argv[0]; p=argparse.ArgumentParser(description='История, сравнение и панель мониторинга DNS Checker'); p.add_argument('--database',default=str(Path(sys.executable if getattr(sys,'frozen',False) else __file__).resolve().parent/'data/history.sqlite3'))
    if command=='web':
        p.add_argument('--host',default='127.0.0.1',help='Адрес прослушивания'); p.add_argument('--port',type=int,default=8765,help='Порт веб-панели'); p.add_argument('--cert',help='TLS-сертификат PEM'); p.add_argument('--key',help='Закрытый ключ TLS'); p.add_argument('--schedule-file',type=Path,help='Явно разрешить редактирование этого расписания отдельным токеном')
        from web_dashboard import serve
        args=p.parse_args(argv[1:]); serve(args); return 0
    if command=='compare': p.add_argument('left'); p.add_argument('right')
    if command=='history': p.add_argument('--agent'); p.add_argument('--profile'); p.add_argument('--domain'); p.add_argument('--limit',type=int,default=30)
    if command=='import-report': p.add_argument('path',type=Path); p.add_argument('--agent',default='local'); p.add_argument('--profile',default='imported')
    a=p.parse_args(argv[1:]); store=obs.Store(a.database)
    if command=='history': result=store.list(a.limit,a.agent,a.profile,a.domain)
    elif command=='compare':
        l,r=store.get(a.left),store.get(a.right)
        if not l or not r: raise ValueError('Отчёт не найден')
        result=obs.compare_reports(l,r)
    elif command=='import-report': result={'id':store.put(json.loads(a.path.read_text(encoding='utf-8-sig')),a.agent,a.profile)}
    else: print(store.metrics(),end=''); return 0
    print(json.dumps(result,ensure_ascii=False,indent=2)); return 0
