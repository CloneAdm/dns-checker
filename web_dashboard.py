"""Панель истории и приём отчётов. Сервер никогда не исполняет команды агентов."""
import html
import asyncio
import hmac
import json
import os
from urllib.parse import urlencode
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from observability import Store, MAX_REPORT, NAME, compare_reports


def same(a,b):
    return bool(a and b and hmac.compare_digest(a.encode(),b.encode()))


def create_app(database, read_token=None, agent_tokens=None, schedule_file=None, schedule_token=None):
    store=Store(database); tokens=agent_tokens or {}; app=FastAPI(title='DNS Checker',docs_url=None,redoc_url=None,openapi_url=None)
    def authorize(request):
        if not read_token: return
        if len(request.headers.getlist('authorization'))>1:raise HTTPException(400,'Неоднозначная авторизация')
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
        response.headers['Content-Security-Policy']="default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        return response
    @app.get('/',response_class=HTMLResponse)
    def index(request:Request,agent:str='',profile:str='',domain:str='',refresh:int=0,before_received:str|None=None,before_id:str|None=None):
        authorize(request);esc=lambda v:html.escape(str(v),quote=True)
        try:page=store.history_page(100,agent or None,profile or None,domain or None,before_received,before_id,strict_filters=False)
        except ValueError as exc:raise HTTPException(400,str(exc))
        rows=page['Rows']
        def usable(row):
            import uuid
            try:uuid.UUID(row['id'])
            except (ValueError,TypeError,AttributeError):return False
            return all(isinstance(row[k],str) and 0<len(row[k])<=limit and row[k].isprintable() for k,limit in (('received',64),('agent',64),('profile',64),('domain',253))) and all(type(row[k]) is int and 0<=row[k]<=100000 for k in ('queries','successful','ips')) and row['successful']<=row['queries']
        sampled=len(rows);rows=[r for r in rows if usable(r)];invalid=sampled-len(rows)
        total=sum(r['queries'] for r in rows); ok=sum(r['successful'] for r in rows)
        out=['<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DNS Checker</title><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}h1,h2{color:#a6e5f3}table{border-collapse:collapse;width:100%}td,th{padding:.75rem;text-align:left;border-bottom:1px solid #35475b}section{background:#1b293c;padding:1rem;border-radius:10px;margin:1rem 0;overflow:auto}input,button{background:#26394d;color:white;padding:.5rem;border:1px solid #53687c}meter{width:110px;accent-color:#5dcbb5}</style><h1>DNS Checker · Центр мониторинга</h1><section>Последние '+str(len(rows))+' запусков · '+str(ok)+' / '+str(total)+' положительных ответов · '+str(len({r['agent'] for r in rows}))+' агентов</section><form method="get">Агент <input name="agent" value="'+esc(agent)+'"> Профиль <input name="profile" value="'+esc(profile)+'"> Домен <input name="domain" value="'+esc(domain)+'"><button>Фильтр</button></form><section><h2>История</h2><form action="/compare" method="get"><label>До <select name="left">']
        if invalid:out[0]=out[0].replace('<h1>DNS Checker · Центр мониторинга</h1>','<h1>DNS Checker · Центр мониторинга</h1><p>Исключены повреждённые строки: '+str(invalid)+'. Выполните аудит SQLite.</p>',1)
        if refresh not in (0,5,15,30,60):raise HTTPException(400,'Обновление: 0, 5, 15, 30 или 60 секунд')
        query={'agent':agent,'profile':profile,'domain':domain}
        page_query={**query,**({'before_received':before_received,'before_id':before_id} if before_id is not None else {})}
        # URL обновления относительный, значения фильтров экранированы.
        links=' · '.join('<a href="/?'+esc(urlencode({**page_query,'refresh':n}))+'">'+('Выкл.' if n==0 else str(n)+' с')+'</a>' for n in (0,5,15,30,60))
        auto=('<meta http-equiv="refresh" content="'+str(refresh)+';url=/?'+esc(urlencode({**page_query,'refresh':refresh}))+'">') if refresh else ''
        out[0]=out[0].replace('<title>DNS Checker</title>',auto+'<title>DNS Checker</title>').replace('<form method="get">','<section>Автообновление: '+links+' · '+('ВКЛ' if refresh else 'ВЫКЛ')+'</section><form method="get"><input type="hidden" name="refresh" value="'+str(refresh)+'">',1)
        from web_charts import timeline
        out[0]=out[0].replace("<section><h2>История</h2>",timeline(rows)+'<form action="/matrix" method="get">Матрица агентов: домен <input name="domain" required value="'+esc(domain)+'"> профиль <input name="profile" value="'+esc(profile or "default")+'"><button>Сравнить</button></form><section><h2>История</h2>')
        options=''.join('<option value="'+esc(r['id'])+'">'+esc(r['received']+' '+r['agent']+'/'+r['profile']+' '+r['domain'])+'</option>' for r in rows)
        out.extend([options,'</select></label> <label>После <select name="right">',options,'</select></label> <button>Сравнить</button></form><table><tr><th>Время UTC</th><th>Агент</th><th>Профиль</th><th>Домен</th><th>DNS</th><th>IP</th></tr>'])
        for r in rows:
            out.append('<tr><td><a href="/report/'+esc(r['id'])+'">'+esc(r['received'][:19])+'</a></td>'+''.join('<td>'+esc(r[k])+'</td>' for k in ('agent','profile','domain'))+f'<td><meter min="0" max="{max(1,r["queries"])}" value="{r["successful"]}"></meter> {r["successful"]}/{r["queries"]}</td><td>{r["ips"]}</td></tr>')
        nav='<p><a href="/?'+esc(urlencode({**query,'refresh':refresh}))+'">Первая страница</a>'
        if page['NextCursor']:nav+=' · <a href="/?'+esc(urlencode({**query,**page['NextCursor'],'refresh':refresh}))+'">Более ранние записи</a>'
        if page['CursorInvalid']:nav+=' · Повреждён курсор; выполните аудит SQLite.'
        return ''.join(out)+'</table>'+nav+'</p></section><a href="/live">Живая сводка SSE</a> · <a href="/incidents">События DNS</a> · <a href="/agents">Агенты</a> · <a href="/operations">Эксплуатация</a>'+(' · <a href="/schedule">Расписание</a>' if schedule_file is not None else '')+' · <a href="/metrics">Метрики Prometheus</a> · <a href="/api/v1/runs">JSON</a></html>'
    def display(title,data):
        return '<!doctype html><html lang="ru"><meta charset="utf-8"><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#1b293c;padding:1rem}</style><a href="/">← История</a><h1>'+html.escape(title)+'</h1><pre>'+html.escape(json.dumps(data,ensure_ascii=False,indent=2))+'</pre></html>'
    def saved_report(run_id):
        try:return store.get(run_id)
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            raise HTTPException(409,'Повреждённый отчёт; выполните аудит SQLite')
    @app.get('/report/{run_id}',response_class=HTMLResponse)
    def report_page(request:Request,run_id:str):
        authorize(request); r=saved_report(run_id)
        if r is None: raise HTTPException(404,'Отчёт не найден')
        return display('Отчёт диагностики',r).replace('<h1>', '<a href="/routes/'+html.escape(run_id,quote=True)+'">Маршруты</a><h1>',1)
    @app.get('/routes/{run_id}',response_class=HTMLResponse)
    def route_page(request:Request,run_id:str):
        authorize(request); r=saved_report(run_id)
        if r is None: raise HTTPException(404,'Отчёт не найден')
        from route_view import page
        return page(r)
    @app.get('/compare',response_class=HTMLResponse)
    def compare(request:Request,left:str,right:str):
        authorize(request); a,b=saved_report(left),saved_report(right)
        if a is None or b is None: raise HTTPException(404,'Отчёт не найден')
        try: return display('Сравнение профилей и агентов',compare_reports(a,b))
        except ValueError as e: raise HTTPException(400,str(e))
    @app.get('/api/v1/matrix')
    def matrix_api(request:Request,domain:str,profile:str='default',max_age:int=3600):
        authorize(request)
        from agent_matrix import latest_matrix
        try:return latest_matrix(store,domain,profile,max_age)
        except ValueError as e:raise HTTPException(400,str(e))
    @app.get('/matrix',response_class=HTMLResponse)
    def matrix_page(request:Request,domain:str,profile:str='default',max_age:int=3600):
        from web_charts import matrix_html
        data=matrix_api(request,domain,profile,max_age)
        return '<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}section{overflow:auto}td,th{padding:.5rem;border-bottom:1px solid #53687c;text-align:left;overflow-wrap:anywhere}</style><a href="/">← История</a><h1>Матрица агентов</h1>'+matrix_html(data)+'</html>'
    @app.get('/api/v1/runs')
    def runs(request:Request,limit:int=100,agent:str|None=None,profile:str|None=None,domain:str|None=None):
        authorize(request); return store.list(limit,agent,profile,domain)
    @app.get('/api/v1/history')
    def history_api(request:Request,limit:int=100,agent:str|None=None,profile:str|None=None,domain:str|None=None,before_received:str|None=None,before_id:str|None=None):
        authorize(request)
        try:return store.history_page(limit,agent,profile,domain,before_received,before_id)
        except ValueError as exc:raise HTTPException(400,str(exc))
    @app.get('/api/v1/runs/{run_id}')
    def detail(request:Request,run_id:str):
        authorize(request); r=saved_report(run_id)
        if r is None: raise HTTPException(404,'Отчёт не найден')
        return r
    @app.get('/api/v1/incidents')
    def incident_api(request:Request,limit:int=100,agent:str|None=None,profile:str|None=None,domain:str|None=None):
        authorize(request);return store.incidents(limit,agent,profile,domain)
    @app.get('/incidents',response_class=HTMLResponse)
    def incident_page(request:Request,agent:str|None=None,profile:str|None=None,domain:str|None=None):
        authorize(request);return display('События DNS — наблюдения, не доказанные аварии',store.incidents(100,agent,profile,domain))
    @app.get('/api/v1/availability')
    def availability_api(request:Request,agent:str,profile:str,domain:str,days:int=1,minimum:int=75,interval:int|None=None,verify:bool=False):
        authorize(request)
        from availability import summarize
        try:return summarize(store,agent,profile,domain,days,minimum,interval=interval,verify=verify)
        except ValueError as exc:raise HTTPException(400,str(exc))
    @app.get('/availability',response_class=HTMLResponse)
    def availability_page(request:Request,agent:str,profile:str,domain:str,days:int=1,minimum:int=75,interval:int|None=None,verify:bool=False):
        return display('Статистика наблюдений — не временной SLA',availability_api(request,agent,profile,domain,days,minimum,interval,verify))
    @app.get('/metrics')
    def metrics(request:Request):
        authorize(request); return PlainTextResponse(store.metrics(),media_type='text/plain; version=0.0.4')
    @app.get('/api/v1/operations')
    def operations_api(request:Request):
        authorize(request)
        from operations_center import overview
        return overview(store,tokens.keys())
    @app.get('/operations',response_class=HTMLResponse)
    def operations_page(request:Request):
        return display('Центр эксплуатации',operations_api(request))
    @app.get('/api/v1/agents')
    def agent_api(request:Request,threshold:int=180):
        authorize(request)
        from agent_health import inventory
        try:return inventory(store,threshold,tokens.keys())
        except ValueError as exc:raise HTTPException(400,str(exc))
    @app.get('/agents',response_class=HTMLResponse)
    def agent_page(request:Request,threshold:int=180):
        return display('Состояние агентов',agent_api(request,threshold))
    @app.post('/api/v1/heartbeat/{agent}')
    def heartbeat(request:Request,agent:str):
        if len(request.headers.getlist('authorization'))>1:raise HTTPException(400,'Неоднозначная авторизация')
        auth=request.headers.get('authorization','');supplied=auth[7:] if auth.startswith('Bearer ') else ''
        if not same(supplied,tokens.get(agent,'')):raise HTTPException(401,'Неизвестный токен агента')
        from agent_health import record
        try:return record(store,agent)
        except ValueError as exc:raise HTTPException(400,str(exc))
    # Ограничение числа одновременно читаемых внешних отчётов в одном процессе.
    ingest_slots=asyncio.Semaphore(8)
    @app.post('/api/v1/ingest')
    async def ingest(request:Request):
        # Проверяем токен до чтения тела, ограничиваем объём независимо от Content-Length.
        if len(request.headers.getlist('authorization'))>1:raise HTTPException(400,'Неоднозначная авторизация')
        auth=request.headers.get('authorization',''); supplied=auth[7:] if auth.startswith('Bearer ') else ''
        allowed=[name for name,token in tokens.items() if same(supplied,token)]
        if not allowed: raise HTTPException(401,'Неизвестный токен агента')
        if ingest_slots.locked():raise HTTPException(503,'Коллектор занят',headers={'Retry-After':'5'})
        async with ingest_slots:
            return await receive_report(request,allowed)

    async def receive_report(request,allowed):
        if any(len(request.headers.getlist(name))>1 for name in ('content-type','content-encoding','content-length')):raise HTTPException(400,'Неоднозначные заголовки отчёта')
        if request.headers.get('content-encoding','identity').strip().lower()!='identity':raise HTTPException(415,'Сжатые отчёты не поддерживаются')
        media=request.headers.get('content-type')
        if media is not None and media.split(';',1)[0].strip().lower()!='application/json':raise HTTPException(415,'Требуется JSON')
        length=request.headers.get('content-length')
        if length is not None:
            if not length.isascii() or not length.isdecimal() or len(length)>20:raise HTTPException(400,'Некорректная длина отчёта')
            if int(length)>MAX_REPORT+4096:raise HTTPException(413,'Отчёт слишком большой')
        body=bytearray()
        async def read_body():
            async for chunk in request.stream():
                if len(body)+len(chunk)>MAX_REPORT+4096:raise HTTPException(413,'Отчёт слишком большой')
                body.extend(chunk)
        try:await asyncio.wait_for(read_body(),timeout=20)
        except asyncio.TimeoutError:raise HTTPException(408,'Истекло время приёма отчёта')
        if length is not None and int(length)!=len(body):raise HTTPException(400,'Длина отчёта не соответствует телу')
        try:
            from starlette.concurrency import run_in_threadpool
            def validate_and_store():
                from strict_json import loads
                from collector_validation import validate
                import uuid
                data=loads(body.decode('utf-8-sig'))
                if not isinstance(data,dict) or set(data)!={'agent','profile','id','report'}:raise ValueError('Некорректный конверт отчёта')
                if data['agent'] not in allowed:raise HTTPException(403,'Токен не соответствует агенту')
                if not isinstance(data['profile'],str) or not NAME.fullmatch(data['profile']) or not isinstance(data['id'],str):raise ValueError('Некорректная идентичность отчёта')
                uuid.UUID(data['id'])
                validate(data['report'])
                return store.put(data['report'],data['agent'],data['profile'],data['id'])
            id=await run_in_threadpool(validate_and_store)
        except (ValueError,KeyError,TypeError,AttributeError,RecursionError,OverflowError): raise HTTPException(400,'Некорректный отчёт или идентификатор')
        return {'id':id,'status':'stored'}
    from web_live import install
    install(app,store,authorize)
    if schedule_file is not None:
        import check_dns as engine
        from web_schedule import install as install_schedule
        install_schedule(app,schedule_file,read_token,schedule_token,authorize,engine)
    return app


def serve(args):
    import uvicorn
    token=os.environ.get('DNS_CHECKER_WEB_TOKEN'); tokens=json.loads(os.environ.get('DNS_CHECKER_AGENT_TOKENS','{}'))
    if not isinstance(tokens,dict) or any(not isinstance(k,str) or not isinstance(v,str) or len(v)<24 for k,v in tokens.items()) or len(set(tokens.values()))!=len(tokens): raise ValueError('Токены агентов должны быть уникальными, длиной не менее 24 символов')
    if args.host not in ('127.0.0.1','::1','localhost') and (not token or len(token)<24 or not args.cert or not args.key): raise ValueError('Внешний bind требует TLS и DNS_CHECKER_WEB_TOKEN длиной не менее 24 символов')
    uvicorn.run(create_app(args.database,token,tokens,getattr(args,'schedule_file',None),os.environ.get('DNS_CHECKER_SCHEDULE_TOKEN')),host=args.host,port=args.port,ssl_certfile=args.cert,ssl_keyfile=args.key)
