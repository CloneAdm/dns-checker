"""Строгий JSON на внешней границе: дубликаты ключей и NaN запрещены."""
import json
import math


def _check_depth(raw):
    # JSON strings may contain brackets and escaped quotes; only structural
    # delimiters contribute to the pre-parse nesting budget.
    depth=0; quoted=False; escaped=False
    for char in raw:
        if quoted:
            if escaped:escaped=False
            elif char=='\\':escaped=True
            elif char=='"':quoted=False
        elif char=='"':quoted=True
        elif char in '[{':
            depth+=1
            if depth>25:raise ValueError('Слишком сложный JSON')
        elif char in ']}':depth-=1


def loads(raw):
    if isinstance(raw,(bytes,bytearray)):
        raw=raw.decode(json.detect_encoding(raw),errors='surrogatepass')
    if not isinstance(raw,str):raise TypeError('JSON must be text or bytes')
    _check_depth(raw)
    def pairs(items):
        result={}
        for key,value in items:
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
    stack=[(iter((value,)),0)];nodes=0
    while stack:
        items,depth=stack[-1]
        try:item=next(items)
        except StopIteration:
            stack.pop();continue
        nodes+=1
        if depth>24 or nodes>250000:raise ValueError('Слишком сложный JSON')
        if isinstance(item,float) and not math.isfinite(item):raise ValueError('Недопустимое число JSON')
        # Непарные UTF-16 суррогаты недопустимы в последующей UTF-8 записи.
        if isinstance(item,str) and any(0xD800<=ord(c)<=0xDFFF for c in item):raise ValueError('Недопустимая строка Unicode')
        if isinstance(item,dict):
            if any(any(0xD800<=ord(c)<=0xDFFF for c in k) for k in item):raise ValueError('Недопустимый ключ Unicode')
            stack.append((iter(item.values()),depth+1))
        elif isinstance(item,list):stack.append((iter(item),depth+1))
    return value


def read_file(path, limit=100_000):
    """Ограничиваем чтение до разбора; BOM разрешён для локальных файлов Windows."""
    from pathlib import Path
    if type(limit) is not int or limit<1:raise ValueError('Некорректный лимит JSON-файла')
    with Path(path).open('rb') as handle:
        raw=handle.read(limit+1)
    if len(raw)>limit:raise ValueError('JSON-файл слишком большой')
    return loads(raw.decode('utf-8-sig'))
