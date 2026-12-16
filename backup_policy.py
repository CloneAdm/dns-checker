"""Ротация только собственных резервных копий, отдельная папка и явный запуск."""
import datetime as dt
import hashlib
import os
from pathlib import Path
import re
import threading
import uuid
from database_tools import backup, inspect
from scheduler import exclusive


def rotate(source,directory,keep=7):
    from cancellation import checkpoint,Cancelled
    checkpoint()
    if type(keep) is not int or not 1<=keep<=365:raise ValueError('Хранить от 1 до 365 копий')
    source=Path(source).resolve(strict=True); directory=Path(directory).resolve();directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    # Разные исходные базы никогда не ротируют копии друг друга.
    key=hashlib.sha256(str(source).encode()).hexdigest()[:16]
    pattern=re.compile(r'dns-checker-'+key+r'-\d{8}T\d{12}Z-[a-f0-9]{32}\.sqlite3')
    with exclusive(directory/('backup-'+key+'.json')):
        stamp=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        target=directory/f'dns-checker-{key}-{stamp}-{uuid.uuid4().hex}.sqlite3'
        result=backup(source,target)
        candidates=sorted((p for p in directory.iterdir() if pattern.fullmatch(p.name) and p.is_file() and not p.is_symlink() and p!=source),key=lambda p:p.name,reverse=True)
        removed=[];skipped=[]
        # Новая проверенная копия всегда сохраняется, даже при переводе часов назад.
        retained=1
        for p in candidates:
            checkpoint()
            if p==target:continue
            # Повреждённые файлы не занимают квоту годных копий.
            try:inspect(p)
            except Cancelled:raise
            except Exception:skipped.append(p.name);continue
            if retained<keep:
                retained+=1;continue
            checkpoint()
            p.unlink();removed.append(p.name)
        return {**result,'Removed':removed,'Skipped':skipped,'Keep':keep}


def run(source,directory,keep=7,every=86400,cycles=1,stop=None,emit=lambda _:None):
    if type(every) is not int or not 300<=every<=2592000 or type(cycles) is not int or not 0<=cycles<=10000:raise ValueError('Интервал 300–2592000 секунд; циклы 0–10000')
    if type(keep) is not int or not 1<=keep<=365:raise ValueError('Хранить от 1 до 365 копий')
    from cancellation import current,scope,Cancelled
    if stop is None:stop=current.get()
    if stop is None:stop=threading.Event()
    count=0;last=None
    while not stop.is_set() and (not cycles or count<cycles):
        try:
            with scope(stop):last=rotate(source,directory,keep)
        except Cancelled:
            if stop.is_set():break
            raise
        count+=1;emit(last)
        if cycles and count>=cycles:break
        stop.wait(every)
    return {'Completed':count,'Cancelled':stop.is_set(),'Last':last}
