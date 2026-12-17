"""Опциональный редактор фиксированного файла расписания. Не запускает задачи и команды."""
import asyncio
import hashlib
import html
import json
from pathlib import Path
from fastapi import HTTPException,Request
from fastapi.responses import HTMLResponse,PlainTextResponse
import scheduler
from strict_json import loads


class Conflict(ValueError):
    pass


def read(path,engine):
    from cancellation import checkpoint
    from release_verify import read_bounded_file
    checkpoint()
    path=Path(path)
    try:raw=read_bounded_file(path,100000,'Расписание слишком большое')
    except FileNotFoundError:
        if path.exists() or path.is_symlink():raise
        return {'Jobs':[],'Revision':hashlib.sha256(b'').hexdigest()}
    return {'Jobs':scheduler.validate(loads(raw.decode('utf-8-sig')),engine),'Revision':hashlib.sha256(raw).hexdigest()}


def write(path,engine,jobs,revision):
    from cancellation import checkpoint
    checkpoint()
    # Пустой массив явно удаляет все задания; запуск пустого расписания запрещён.
    if jobs!=[]:jobs=scheduler.validate(jobs,engine)
    path=Path(path)
    try:
        with scheduler.exclusive(path):
            if revision!=read(path,engine)['Revision']:raise Conflict('Расписание изменилось; перечитайте его')
            checkpoint()
            if jobs:scheduler.save(path,jobs,engine)
            else:path.unlink(missing_ok=True)
            return read(path,engine)
    except ValueError as exc:
        if isinstance(exc,Conflict):raise
        if str(exc)=='Это расписание уже выполняется другим процессом':raise Conflict('Остановите расписание перед изменением') from exc
        raise


SCRIPT=r'''const f=document.getElementById('editor');
let revision=f.dataset.revision;
f.addEventListener('submit',async e=>{e.preventDefault();const button=f.querySelector('button');button.disabled=true;const out=document.getElementById('result');try{const jobs=JSON.parse(document.getElementById('jobs').value);const r=await fetch('/api/v1/schedule',{method:'PUT',credentials:'same-origin',headers:{'Content-Type':'application/json','X-DNS-Checker-Schedule-Token':document.getElementById('token').value,'If-Match':revision},body:JSON.stringify(jobs)});const data=await r.json();if(!r.ok)throw Error(typeof data.detail==='string'?data.detail:'HTTP '+r.status);revision=data.Revision;document.getElementById('jobs').value=JSON.stringify(data.Jobs,null,2);out.textContent='Сохранено. Запустите расписание отдельно.';}catch(err){out.textContent=String(err.message);}finally{document.getElementById('token').value='';button.disabled=false;}});'''


def install(app,path,read_token,write_token,authorize,engine):
    from web_dashboard import same
    if not read_token or len(read_token)<24 or not write_token or len(write_token)<32 or same(read_token,write_token):raise ValueError('Веб-редактор требует разные токены чтения (24+) и записи (32+)')
    path=Path(path).resolve()
    def load():
        try:return read(path,engine)
        except (OSError,ValueError,TypeError,RecursionError):raise HTTPException(400,'Не удалось прочитать расписание')
    @app.get('/api/v1/schedule')
    def get(request:Request):
        authorize(request);return load()
    @app.put('/api/v1/schedule')
    async def put(request:Request):
        authorize(request)
        if any(len(request.headers.getlist(name))>1 for name in ('X-DNS-Checker-Schedule-Token','If-Match','Content-Type','Content-Encoding','Sec-Fetch-Site')):raise HTTPException(400,'Неоднозначные заголовки расписания')
        if not same(request.headers.get('X-DNS-Checker-Schedule-Token',''),write_token):raise HTTPException(403,'Требуется отдельный токен записи')
        if request.headers.get('sec-fetch-site') not in (None,'same-origin','none'):raise HTTPException(403,'Только запросы своего источника')
        if request.headers.get('content-type','').split(';')[0].strip().lower()!='application/json':raise HTTPException(415,'Требуется JSON')
        if request.headers.get('content-encoding','identity').strip().lower()!='identity':raise HTTPException(415,'Сжатое расписание не поддерживается')
        revision=request.headers.get('if-match')
        if not revision:raise HTTPException(428,'Требуется ревизия расписания')
        body=bytearray()
        async def collect():
            async for chunk in request.stream():
                if len(body)+len(chunk)>100000:raise HTTPException(413,'Расписание слишком большое')
                body.extend(chunk)
        try:await asyncio.wait_for(collect(),timeout=10)
        except asyncio.TimeoutError:raise HTTPException(408,'Истекло время чтения')
        try:
            from starlette.concurrency import run_in_threadpool
            return await run_in_threadpool(lambda:write(path,engine,loads(body.decode('utf-8-sig')),revision))
        except Conflict as exc:raise HTTPException(409,str(exc))
        except (ValueError,TypeError,KeyError,OSError,RecursionError):raise HTTPException(400,'Недопустимое расписание или ошибка записи')
    @app.get('/schedule',response_class=HTMLResponse)
    def page(request:Request):
        authorize(request);data=load();escape=html.escape
        return '<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Расписание</title><style>body{background:#111b29;color:#e3edf6;font:16px system-ui;margin:2rem}a{color:#8ddce9}textarea,input,button{background:#26394d;color:white;padding:.7rem;border:1px solid #53687c}textarea{box-sizing:border-box;width:100%;min-height:320px}label{display:block;margin:1rem 0}</style><a href="/">← История</a><h1>Расписание мониторинга</h1><p>0–20 задач (пустой массив удаляет расписание), интервалы 30–86400 секунд. Изменения не запускают диагностику. Остановите активное расписание перед сохранением.</p><form id="editor" data-revision="'+escape(data['Revision'],quote=True)+'"><label for="jobs">Задачи JSON</label><textarea id="jobs" required>'+escape(json.dumps(data['Jobs'],ensure_ascii=False,indent=2))+'</textarea><label>Токен записи <input id="token" type="password" autocomplete="off" required></label><button>Проверить и сохранить</button></form><p id="result" role="status"></p><script src="/schedule.js" defer></script></html>'
    @app.get('/schedule.js')
    def js(request:Request):
        authorize(request);return PlainTextResponse(SCRIPT,media_type='text/javascript')
