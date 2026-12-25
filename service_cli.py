"""Команды истории и локального сервера, независимые от основного CLI."""
import argparse
import json
import sys
from pathlib import Path
import observability as obs


def main(argv,engine=None):
    command=argv[0]; p=argparse.ArgumentParser(description='История, сравнение и панель мониторинга DNS Checker'); p.add_argument('--database'); p.add_argument('--config',type=Path)
    import runtime_paths
    runtime_paths.add_args(p)
    if engine is None:import check_dns as engine
    def resolve(a):
        paths=runtime_paths.select(engine.ROOT,a.portable,a.runtime_root);paths.require_choice()
        database=a.database
        if database is None:
            # History remains independent of DNS validation and resolver selection.
            from strict_json import read_file
            base=read_file(engine.ROOT/'config.json',2_000_000)
            if not isinstance(base,dict):raise ValueError('Invalid base configuration')
            database=base.get('Database',runtime_paths.DEFAULT_DB)
            overlay=runtime_paths.read_overlay(paths,a.config)
            if a.config or overlay.exists():
                local=read_file(overlay,2_000_000)
                if not isinstance(local,dict):raise ValueError('Invalid local configuration')
                database=local.get('Database',database)
        a.database=str(paths.resolve(database,'database'))
        return a
    if command=='web':
        p.add_argument('--host',default='127.0.0.1',help='Адрес прослушивания'); p.add_argument('--port',type=int,default=8765,help='Порт веб-панели'); p.add_argument('--cert',help='TLS-сертификат PEM'); p.add_argument('--key',help='Закрытый ключ TLS'); p.add_argument('--schedule-file',type=Path,help='Явно разрешить редактирование этого расписания отдельным токеном')
        from web_dashboard import serve
        args=resolve(p.parse_args(argv[1:])); serve(args); return 0
    if command=='compare': p.add_argument('left'); p.add_argument('right')
    if command=='history': p.add_argument('--agent'); p.add_argument('--profile'); p.add_argument('--domain'); p.add_argument('--limit',type=int,default=30)
    if command=='import-report': p.add_argument('path',type=Path); p.add_argument('--agent',default='local'); p.add_argument('--profile',default='imported')
    a=resolve(p.parse_args(argv[1:])); store=obs.Store(a.database)
    if command=='history': result=store.list(a.limit,a.agent,a.profile,a.domain)
    elif command=='compare':
        result=store.compare_saved(a.left,a.right)
    elif command=='import-report': result={'id':store.put(json.loads(a.path.read_text(encoding='utf-8-sig')),a.agent,a.profile)}
    else: print(store.metrics(),end=''); return 0
    print(json.dumps(result,ensure_ascii=False,indent=2)); return 0
