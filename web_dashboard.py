"""Панель истории и приём отчётов. Сервер никогда не исполняет команды агентов."""
import html
import hmac
import json
import os
from urllib.parse import urlencode
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from observability import Store, MAX_REPORT, compare_reports


def same(a,b):
    return bool(a and b and hmac.compare_digest(a.encode(),b.encode()))


def create_app(database, read_token=None, agent_tokens=None):
    store=Store(database); tokens=agent_tokens or {}; app=FastAPI(title='DNS Checker',docs_url=None,redoc_url=None,openapi_url=None)
    def authorize(request):
        if not read_token: return
        import base64
        try:
            scheme,raw=request.headers.get('authorization','').split(' ',1)
            username,password=base64.b64decode(raw,validate=True).decode().split(':',1)
            if scheme.lower()=='basic' and username=='checker' and same(password,read_token): return
        except (ValueError,UnicodeError): pass
        raise HTTPException(401,'Требуется авторизация',headers={'WWW-Authenticate':'Basic realm="DNS Checker"'})
    @app.middleware('http')
    async def headers(request,call_next):
        response=await call_next(request)
        response.headers['Cache-Control']='no-store'; response.headers['X-Content-Type-Options']='nosniff'; response.headers['X-Frame-Options']='DENY'
        response.headers['Content-Security-Policy']="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        return response
    @app.get('/',response_class=HTMLResponse)
    def index(request:Request,agent:str='',profile:str='',domain:str=''):
        authorize(request); rows=store.list(100,agent or None,profile or None,domain or None); esc=lambda v:html.escape(str(v),quote=True)
        total=sum(r['queries'] for r in rows); ok=sum(r['successful'] for r in rows)
        out=['<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DNS Checker</title><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}h1,h2{color:#a6e5f3}table{border-collapse:collapse;width:100%}td,th{padding:.75rem;text-align:left;border-bottom:1px solid #35475b}section{background:#1b293c;padding:1rem;border-radius:10px;margin:1rem 0;overflow:auto}input,button{background:#26394d;color:white;padding:.5rem;border:1px solid #53687c}meter{width:110px;accent-color:#5dcbb5}</style><h1>DNS Checker · Центр мониторинга</h1><section>Последние '+str(len(rows))+' запусков · '+str(ok)+' / '+str(total)+' положительных ответов · '+str(len({r['agent'] for r in rows}))+' агентов</section><form method="get">Агент <input name="agent" value="'+esc(agent)+'"> Профиль <input name="profile" value="'+esc(profile)+'"> Домен <input name="domain" value="'+esc(domain)+'"><button>Фильтр</button></form><section><h2>История</h2><form action="/compare" method="get"><label>До <select name="left">']
        options=''.join('<option value="'+esc(r['id'])+'">'+esc(r['received']+' '+r['agent']+'/'+r['profile']+' '+r['domain'])+'</option>' for r in rows)
        out.extend([options,'</select></label> <label>После <select name="right">',options,'</select></label> <button>Сравнить</button></form><table><tr><th>Время UTC</th><th>Агент</th><th>Профиль</th><th>Домен</th><th>DNS</th><th>IP</th></tr>'])
        for r in rows:
            out.append('<tr><td><a href="/report/'+esc(r['id'])+'">'+esc(r['received'][:19])+'</a></td>'+''.join('<td>'+esc(r[k])+'</td>' for k in ('agent','profile','domain'))+f'<td><meter min="0" max="{max(1,r["queries"])}" value="{r["successful"]}"></meter> {r["successful"]}/{r["queries"]}</td><td>{r["ips"]}</td></tr>')
        return ''.join(out)+'</table></section><a href="/metrics">Метрики Prometheus</a> · <a href="/api/v1/runs">JSON</a></html>'
    def display(title,data):
        return '<!doctype html><html lang="ru"><meta charset="utf-8"><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#1b293c;padding:1rem}</style><a href="/">← История</a><h1>'+html.escape(title)+'</h1><pre>'+html.escape(json.dumps(data,ensure_ascii=False,indent=2))+'</pre></html>'
    @app.get('/report/{run_id}',response_class=HTMLResponse)
    def report_page(request:Request,run_id:str):
        authorize(request); r=store.get(run_id)
        if r is None: raise HTTPException(404,'Отчёт не найден')
        return display('Отчёт диагностики',r)
    @app.get('/compare',response_class=HTMLResponse)
    def compare(request:Request,left:str,right:str):
        authorize(request); a,b=store.get(left),store.get(right)
        if a is None or b is None: raise HTTPException(404,'Отчёт не найден')
        try: return display('Сравнение профилей и агентов',compare_reports(a,b))
        except ValueError as e: raise HTTPException(400,str(e))
    @app.get('/api/v1/runs')
    def runs(request:Request,limit:int=100,agent:str|None=None,profile:str|None=None,domain:str|None=None):
        authorize(request); return store.list(limit,agent,profile,domain)
    @app.get('/api/v1/runs/{run_id}')
    def detail(request:Request,run_id:str):
        authorize(request); r=store.get(run_id)
        if r is None: raise HTTPException(404,'Отчёт не найден')
        return r
    @app.get('/metrics')
    def metrics(request:Request):
        authorize(request); return PlainTextResponse(store.metrics(),media_type='text/plain; version=0.0.4')
    @app.post('/api/v1/ingest')
    async def ingest(request:Request):
        # Проверяем токен до чтения тела, ограничиваем объём независимо от Content-Length.
        auth=request.headers.get('authorization',''); supplied=auth[7:] if auth.startswith('Bearer ') else ''
        allowed=[name for name,token in tokens.items() if same(supplied,token)]
        if not allowed: raise HTTPException(401,'Неизвестный токен агента')
        body=bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body)>MAX_REPORT+4096: raise HTTPException(413,'Отчёт слишком большой')
        try:
            data=json.loads(body)
            if not isinstance(data,dict): raise ValueError('Некорректный отчёт')
            if data.get('agent') not in allowed: raise HTTPException(403,'Токен не соответствует агенту')
            from starlette.concurrency import run_in_threadpool
            id=await run_in_threadpool(store.put,data['report'],data['agent'],data['profile'],data['id'])
        except (ValueError,KeyError,TypeError,AttributeError,RecursionError): raise HTTPException(400,'Некорректный отчёт или идентификатор')
        return {'id':id,'status':'stored'}
    return app


def serve(args):
    import uvicorn
    token=os.environ.get('DNS_CHECKER_WEB_TOKEN'); tokens=json.loads(os.environ.get('DNS_CHECKER_AGENT_TOKENS','{}'))
    if not isinstance(tokens,dict) or any(not isinstance(k,str) or not isinstance(v,str) or len(v)<24 for k,v in tokens.items()) or len(set(tokens.values()))!=len(tokens): raise ValueError('Токены агентов должны быть уникальными, длиной не менее 24 символов')
    if args.host not in ('127.0.0.1','::1','localhost') and (not token or len(token)<24 or not args.cert or not args.key): raise ValueError('Внешний bind требует TLS и DNS_CHECKER_WEB_TOKEN длиной не менее 24 символов')
    uvicorn.run(create_app(args.database,token,tokens),host=args.host,port=args.port,ssl_certfile=args.cert,ssl_keyfile=args.key)
