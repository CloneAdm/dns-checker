"""Живая сводка SSE: только чтение, ограниченные потоки, без внешних скриптов."""
import asyncio
import json
import sqlite3
from fastapi import Request, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse, JSONResponse
from starlette.concurrency import run_in_threadpool

PAGE = """<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DNS Checker · Live</title><style>body{font:16px system-ui;background:#111b29;color:#e3edf6;margin:2rem}a{color:#8ddce9}section{background:#1b293c;padding:1rem;margin:1rem 0;overflow:auto;border-radius:8px}table{border-collapse:collapse;width:100%}td,th{padding:.6rem;text-align:left;border-bottom:1px solid #35475b}h1,h2,strong{color:#a6e5f3}meter{accent-color:#5dcbb5}</style><a href="/">← История</a><h1>Живая сводка</h1><p id="state">Подключение…</p><section><h2>Последние 20 запусков</h2><p><strong id="totals">—</strong> положительных DNS-ответов</p><meter id="ratio" min="0" max="100" value="0"></meter></section><section><table><thead><tr><th>Время UTC</th><th>Агент</th><th>Профиль</th><th>Домен</th><th>DNS</th></tr></thead><tbody id="rows"></tbody></table></section><script src="/live.js" defer></script></html>"""
SCRIPT = """const state=document.getElementById('state');const totals=document.getElementById('totals');const ratio=document.getElementById('ratio');const rows=document.getElementById('rows');const stream=new EventSource('/api/v1/live');
stream.onmessage=e=>{try{
 const d=JSON.parse(e.data);
 if(d&&d.Error==='UNAVAILABLE'){state.textContent='Хранилище временно недоступно (показан последний снимок)';return}
 const count=n=>Number.isSafeInteger(n)&&n>=0;
 if(!Array.isArray(d.RecentRuns)||d.RecentRuns.length>20||!count(d.Successful)||!count(d.Queries)||d.Successful>d.Queries)throw Error('invalid snapshot');
 const fragment=document.createDocumentFragment();let successful=0,queries=0;
 for(const r of d.RecentRuns){
  if(!r||![r.received,r.agent,r.profile,r.domain].every(x=>typeof x==='string')||!count(r.successful)||!count(r.queries)||r.successful>r.queries)throw Error('invalid row');
  successful+=r.successful;queries+=r.queries;
  const tr=document.createElement('tr');for(const value of [r.received,r.agent,r.profile,r.domain,r.successful+'/'+r.queries]){const td=document.createElement('td');td.textContent=value;tr.append(td)}fragment.append(tr)
 }
 if(successful!==d.Successful||queries!==d.Queries)throw Error('inconsistent totals');
 rows.replaceChildren(fragment);totals.textContent=d.Successful+' / '+d.Queries;ratio.value=d.Queries?100*d.Successful/d.Queries:0;state.textContent='Соединение активно';
}catch(err){state.textContent='Некорректные данные (показан последний снимок)'}};
stream.onerror=()=>{state.textContent='Переподключение… (показаны последние полученные данные)'};window.addEventListener('pagehide',()=>stream.close());"""


def snapshot(rows):
    if not isinstance(rows,list) or len(rows)>20:
        return {'Error':'INVALID_SNAPSHOT'}
    clean=[];ids=set()
    bounds={'received':64,'agent':64,'profile':64,'domain':253}
    for row in rows:
        if not isinstance(row,dict) or not all(isinstance(row.get(k),str) and 1<=len(row[k])<=limit and row[k].isprintable() for k,limit in bounds.items()):
            return {'Error':'INVALID_SNAPSHOT'}
        queries,successful=row.get('queries'),row.get('successful')
        if type(queries) is not int or type(successful) is not int or not 0<=successful<=queries<=100000:
            return {'Error':'INVALID_SNAPSHOT'}
        if 'id' in row and (not isinstance(row['id'],str) or not 1<=len(row['id'])<=64 or not row['id'].isprintable()):return {'Error':'INVALID_SNAPSHOT'}
        if 'id' in row:
            if row['id'] in ids:return {'Error':'INVALID_SNAPSHOT'}
            ids.add(row['id'])
        if 'ips' in row and (type(row['ips']) is not int or not 0<=row['ips']<=100000):return {'Error':'INVALID_SNAPSHOT'}
        clean.append({k:row[k] for k in (*bounds,'queries','successful','id','ips') if k in row})
    return {'RecentRuns':clean,'Queries':sum(r['queries'] for r in clean),'Successful':sum(r['successful'] for r in clean)}


class LimitedStreamingResponse(StreamingResponse):
    """Hold a slot for the actual ASGI response, including early disconnects."""
    def __init__(self,slots,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.slots=slots

    async def __call__(self,scope,receive,send):
        if self.slots.locked():
            await JSONResponse({'detail':'Достигнут лимит живых подключений'},status_code=503,headers={'Retry-After':'5'})(scope,receive,send)
            return
        async with self.slots:
            await super().__call__(scope,receive,send)


def install(app, store, authorize):
    slots = asyncio.Semaphore(8)

    @app.get('/live', response_class=HTMLResponse)
    def page(request: Request):
        authorize(request)
        return PAGE

    @app.get('/live.js')
    def script(request: Request):
        authorize(request)
        return PlainTextResponse(SCRIPT, media_type='application/javascript')

    @app.get('/api/v1/live')
    async def live(request: Request, samples: int = 60, interval: int = 2):
        authorize(request)
        if not 1 <= samples <= 60 or not 2 <= interval <= 30:
            raise HTTPException(400, 'samples: 1–60; interval: 2–30 секунд')
        async def stream():
            yield 'retry: 5000\n\n'
            for i in range(samples):
                if await request.is_disconnected():
                    break
                try:
                    rows=await run_in_threadpool(store.list,20)
                    data=snapshot(rows)
                except (sqlite3.Error,OSError,ValueError,TypeError,KeyError):
                    data={'Error':'UNAVAILABLE'}
                if await request.is_disconnected():break
                yield 'data: '+json.dumps(data,ensure_ascii=False)+'\n\n'
                if i+1<samples:await asyncio.sleep(interval)
        return LimitedStreamingResponse(slots,stream(),media_type='text/event-stream',headers={'X-Accel-Buffering':'no'})
