"""Строгий JSON на внешней границе: дубликаты ключей и NaN запрещены."""
import json
import math

MAX_JSON_BYTES=16_000_000


def loads(raw):
    from cancellation import checkpoint
    checkpoint()
    if isinstance(raw,(bytes,bytearray)):
        if len(raw)>MAX_JSON_BYTES:raise ValueError('JSON слишком большой')
        raw=bytes(raw).decode('utf-8-sig')
    elif not isinstance(raw,str):raise ValueError('JSON требует UTF-8 текст')
    if len(raw)>MAX_JSON_BYTES:raise ValueError('JSON слишком большой')
    def pairs(items):
        result={}
        for index,(key,value) in enumerate(items):
            if index%256==0:checkpoint()
            if key in result:raise ValueError('Повторяющийся ключ JSON')
            result[key]=value
        return result
    def constant(_):raise ValueError('Недопустимое число JSON')
    def integer(text):
        if len(text.lstrip('-'))>1024:raise ValueError('Слишком большое целое JSON')
        return int(text)
    try:
        value=json.loads(raw,object_pairs_hook=pairs,parse_constant=constant,parse_int=integer)
    except RecursionError as exc:
        raise ValueError("Слишком глубокий JSON") from exc
    stack=[(value,0)];nodes=0
    while stack:
        item,depth=stack.pop();nodes+=1
        if nodes%256==0:checkpoint()
        if depth>24 or nodes>250000:raise ValueError('Слишком сложный JSON')
        if isinstance(item,float) and not math.isfinite(item):raise ValueError('Недопустимое число JSON')
        # Непарные UTF-16 суррогаты недопустимы в последующей UTF-8 записи.
        if isinstance(item,str) and any(0xD800<=ord(c)<=0xDFFF for c in item):raise ValueError('Недопустимая строка Unicode')
        if isinstance(item,(dict,list)) and nodes+len(stack)+len(item)>250000:raise ValueError('Слишком сложный JSON')
        if isinstance(item,dict):
            if any(any(0xD800<=ord(c)<=0xDFFF for c in k) for k in item):raise ValueError('Недопустимый ключ Unicode')
            stack.extend((v,depth+1) for v in item.values())
        elif isinstance(item,list):stack.extend((v,depth+1) for v in item)
    checkpoint()
    return value


def read_file(path, limit=100_000):
    """Ограничиваем чтение до разбора; BOM разрешён для локальных файлов Windows."""
    from cancellation import checkpoint
    checkpoint()
    if type(limit) is not int or not 1<=limit<=MAX_JSON_BYTES:raise ValueError('Некорректный лимит JSON')
    from release_verify import read_bounded_file
    raw=read_bounded_file(path,limit,'JSON-файл слишком большой')
    return loads(raw.decode('utf-8-sig'))
