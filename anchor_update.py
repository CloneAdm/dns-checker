"""Явное получение подписанных корневых ключей IANA в новый пакет.

Не обновляет активное доверие и не реализует RFC 5011. Снимок требует решения оператора.
"""
import hashlib
import os
from pathlib import Path
import tempfile
import time
import re
import hmac
import zipfile
import httpx

BASE='https://data.iana.org/root-anchors/'


def fetch(client,name,limit,deadline):
    from cancellation import checkpoint
    checkpoint()
    if time.monotonic()>=deadline:raise TimeoutError('Истёк бюджет загрузки IANA')
    with client.stream('GET',BASE+name,headers={'Accept-Encoding':'identity'},follow_redirects=False) as response:
        if response.headers.get('content-encoding','identity').lower()!='identity':raise ValueError('Неожиданное сжатие файла IANA')
        if response.status_code!=200:raise ValueError('IANA: ожидается HTTP 200 без перенаправления')
        length=response.headers.get('content-length')
        if length is not None and (not re.fullmatch(r'[0-9]{1,9}',length) or int(length)>limit):raise ValueError('Недопустимая длина файла IANA')
        raw=bytearray()
        for chunk in response.iter_bytes(chunk_size=8192):
            checkpoint()
            if time.monotonic()>deadline:raise TimeoutError('Истёк бюджет загрузки IANA')
            raw.extend(chunk)
            if len(raw)>limit:raise ValueError('Превышен размер файла IANA')
    if time.monotonic()>=deadline:raise TimeoutError('Истёк бюджет загрузки IANA')
    checkpoint()
    if not raw:raise ValueError('Пустой файл IANA')
    if length is not None and len(raw)!=int(length):raise ValueError('Неполный файл IANA')
    return bytes(raw)


def stage(destination,ca,pin,client=None):
    from root_anchors import load_cms
    from contextlib import nullcontext
    from cancellation import checkpoint
    checkpoint()
    destination=Path(destination)
    if destination.exists() or destination.is_symlink():raise FileExistsError('Назначение существует')
    if not isinstance(pin,str) or not re.fullmatch('[0-9a-fA-F]{64}',pin):raise ValueError('Нужна независимо доверенная SHA256 CA')
    with Path(ca).open('rb') as f:ca_bytes=f.read(262145)
    if not ca_bytes or len(ca_bytes)>262144 or not hmac.compare_digest(hashlib.sha256(ca_bytes).hexdigest(),pin.lower()):raise ValueError('CA не соответствует доверенной SHA256')
    deadline=time.monotonic()+30
    with (nullcontext(client) if client is not None else httpx.Client(timeout=10,follow_redirects=False,trust_env=False)) as http:
        try:xml=fetch(http,'root-anchors.xml',65536,deadline);sig=fetch(http,'root-anchors.p7s',262144,deadline)
        except httpx.HTTPError as exc:raise ValueError('Не удалось получить файлы IANA: '+type(exc).__name__) from exc
    with tempfile.TemporaryDirectory() as directory:
        d=Path(directory);(d/'root-anchors.xml').write_bytes(xml);(d/'root-anchors.p7s').write_bytes(sig)
        (d/'ca.pem').write_bytes(ca_bytes)
        anchors=load_cms(d/'root-anchors.xml',d/'root-anchors.p7s',d/'ca.pem',pin)
        fd,name=tempfile.mkstemp(prefix='.anchors-',suffix='.partial',dir=destination.parent);os.close(fd)
        try:
            with zipfile.ZipFile(name,'w',compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr('root-anchors.xml',xml);z.writestr('root-anchors.p7s',sig)
            with open(name,'r+b') as f:
                os.fsync(f.fileno()); bundle_hash=hashlib.sha256(f.read()).hexdigest()
            checkpoint()
            os.link(name,destination)
        finally:Path(name).unlink(missing_ok=True)
    return {'Status':'STAGED','DS':anchors,'SHA256':bundle_hash,'XMLSHA256':hashlib.sha256(xml).hexdigest(),'Note':'Проверенный кандидат; активные ключи не заменены. Требуется решение оператора.'}


def review(path,ca,pin,expected=None,now=None):
    """Повторно проверяем staged ZIP при использовании, без распаковки путей."""
    from cancellation import checkpoint
    checkpoint()
    import io,stat
    from root_anchors import load_cms
    with Path(path).open('rb') as f:raw=f.read(400001)
    if len(raw)>400000:raise ValueError('Слишком большой пакет ключей')
    digest=hashlib.sha256(raw).hexdigest()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or not hmac.compare_digest(digest,expected.lower())):raise ValueError('Пакет не соответствует утверждённой SHA256')
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            limits={'root-anchors.xml':65536,'root-anchors.p7s':262144}
            infos=z.infolist()
            if len(infos)!=2 or {i.filename for i in infos}!=set(limits):raise ValueError('Некорректный состав пакета ключей')
            from release_verify import check_headers
            from zip_layout import archive_limits, validate_payload
            boundaries=archive_limits(raw,infos,z.start_dir,z.comment)
            for i in infos:
                checkpoint()
                start=check_headers(raw,i,boundaries[i.header_offset])
                if i.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('Неподдерживаемое сжатие пакета ключей')
                if i.external_attr & 0x410 or i.orig_filename!=i.filename or i.flag_bits&1 or stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG) or not 0<i.file_size<=limits[i.filename]:raise ValueError('Недопустимая запись пакета')
                validate_payload(raw,i,start)
            checkpoint()
            files={i.filename:z.read(i) for i in infos}
    except (zipfile.BadZipFile,RuntimeError,NotImplementedError) as exc:raise ValueError('Некорректный ZIP ключей') from exc
    checkpoint()
    with tempfile.TemporaryDirectory() as directory:
        d=Path(directory)
        for name,content in files.items():(d/name).write_bytes(content)
        anchors=load_cms(d/'root-anchors.xml',d/'root-anchors.p7s',ca,pin,now)
        checkpoint()
    return {'Status':'VERIFIED','DS':anchors,'SHA256':hashlib.sha256(raw).hexdigest(),'XMLSHA256':hashlib.sha256(files['root-anchors.xml']).hexdigest(),'Note':'Проверен локальный кандидат; активное доверие не изменено.'}


def compare_candidates(current,candidate,ca,pin,current_sha256=None,candidate_sha256=None):
    """Оба снимка проверяются независимо; решение о доверии остаётся оператору."""
    import datetime as dt
    now=dt.datetime.now(dt.timezone.utc)
    before=review(current,ca,pin,current_sha256,now);after=review(candidate,ca,pin,candidate_sha256,now)
    old=set(before['DS']);new=set(after['DS'])
    return {'Status':'UNCHANGED' if old==new else 'CHANGED','Added':sorted(new-old),'Removed':sorted(old-new),'Common':sorted(old&new),'CurrentSHA256':before['SHA256'],'CandidateSHA256':after['SHA256'],'Note':'Сравнение подписанных действующих DS; не RFC 5011, не защита от replay, доверие не изменено.'}
