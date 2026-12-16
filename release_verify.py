"""Проверка публичного ZIP без распаковки и без выполнения кода из архива."""
import argparse
import hashlib
import io
import os
import re
import stat
import unicodedata
import zipfile
from pathlib import Path,PurePosixPath


def check_extra(extra):
    """Отклоняем неоднозначные альтернативные пути в обоих заголовках ZIP."""
    import struct
    offset=0
    while offset<len(extra):
        if len(extra)-offset<4:raise ValueError('Некорректное extra-поле ZIP')
        tag,size=struct.unpack_from('<HH',extra,offset);offset+=4
        if offset+size>len(extra):raise ValueError('Некорректное extra-поле ZIP')
        if tag==0x7075:raise ValueError('Альтернативное имя пути ZIP запрещено')
        offset+=size


def check_headers(raw,item,boundary=None):
    import struct
    check_extra(item.extra)
    offset=item.header_offset
    if offset<0 or offset+30>len(raw) or raw[offset:offset+4]!=b'PK\x03\x04':raise ValueError('Некорректный локальный заголовок ZIP')
    flags,method=struct.unpack_from('<HH',raw,offset+6)
    if flags & ~0x080e or (method!=zipfile.ZIP_DEFLATED and flags&6):raise ValueError('Неподдерживаемые флаги ZIP')
    crc,compressed,uncompressed=struct.unpack_from('<III',raw,offset+14)
    # Малые архивы не нуждаются в ZIP64; при descriptor допустимы нули.
    if any(a!=b and not (flags&8 and a==0) for a,b in zip((crc,compressed,uncompressed),(item.CRC,item.compress_size,item.file_size))):
        raise ValueError('Несогласованные CRC или размеры ZIP')
    n,x=struct.unpack_from('<HH',raw,offset+26)
    end=offset+30+n+x
    if end>len(raw) or flags!=item.flag_bits or method!=item.compress_type:raise ValueError('Несогласованные заголовки ZIP')
    local_name=raw[offset+30:offset+30+n].decode('utf-8' if flags&0x800 else 'cp437')
    if local_name!=item.orig_filename:raise ValueError('Несогласованное имя ZIP')
    check_extra(raw[offset+30+n:end])
    data_end=end+item.compress_size
    limit=len(raw) if boundary is None else boundary
    if data_end>limit:
        raise ValueError('Перекрытие или обрезка данных ZIP')
    if flags&8:
        # The small-archive format uses a 12-byte descriptor with optional
        # signature. A signature-looking CRC is not by itself evidence of one.
        matches=[]
        for start in (data_end,data_end+4):
            if start!=data_end and raw[data_end:start]!=b'PK\x07\x08':
                continue
            if start+12<=limit and struct.unpack_from('<III',raw,start)==(item.CRC,item.compress_size,item.file_size):
                matches.append(start+12)
        if boundary is not None:
            matches=[candidate for candidate in matches if candidate==boundary]
        if len(matches)!=1:
            raise ValueError('Некорректный дескриптор данных ZIP')
        data_end=matches[0]
    if boundary is not None and data_end!=boundary:
        raise ValueError('Неучтённые данные между записями ZIP')
    return end,end+item.compress_size


def check_layout(raw,z,infos):
    """Require one ordinary single-disk ZIP, without hidden prefixes or gaps."""
    import struct
    from cancellation import checkpoint
    end=raw.rfind(b'PK\x05\x06',max(0,len(raw)-65557))
    if end<0 or end+22>len(raw):
        raise ValueError('Не найден конец центрального каталога ZIP')
    disk,central_disk,disk_count,count,size,offset,comment=struct.unpack_from('<4H2IH',raw,end+4)
    if disk or central_disk or disk_count!=count or count!=len(infos):
        raise ValueError('Несогласованный или многотомный каталог ZIP')
    if end+22+comment!=len(raw) or offset+size!=end or offset!=z.start_dir:
        raise ValueError('Неучтённый префикс, хвост или каталог ZIP')
    ordered=sorted(infos,key=lambda item:item.header_offset)
    offsets=[item.header_offset for item in ordered]
    if not offsets or offsets[0]!=0 or len(offsets)!=len(set(offsets)):
        raise ValueError('Неоднозначные смещения записей ZIP')
    bounds={}
    for item,boundary in zip(ordered,offsets[1:]+[offset]):
        checkpoint()
        bounds[item.header_offset]=check_headers(raw,item,boundary)
    return bounds


def check_member(raw,item,start,end):
    """Validate the exact compressed byte range, including stream termination."""
    import zlib
    from cancellation import checkpoint
    count=0;crc=0;digest=hashlib.sha256()
    def consume(chunk):
        nonlocal count,crc
        checkpoint()
        count+=len(chunk)
        if count>item.file_size:
            raise ValueError('Размер распакованного потока ZIP превышен')
        crc=zlib.crc32(chunk,crc)
        digest.update(chunk)
    if end-start!=item.compress_size:
        raise ValueError('Несогласованная длина сжатых данных ZIP')
    if item.compress_type==zipfile.ZIP_STORED:
        if item.compress_size!=item.file_size:
            raise ValueError('Несогласованный размер ZIP без сжатия')
        for offset in range(start,end,65536):
            consume(raw[offset:min(end,offset+65536)])
    elif item.compress_type==zipfile.ZIP_DEFLATED:
        decoder=zlib.decompressobj(-zlib.MAX_WBITS)
        try:
            for offset in range(start,end,65536):
                pending=raw[offset:min(end,offset+65536)]
                while pending:
                    checkpoint()
                    if decoder.eof:
                        raise ValueError('Лишние сжатые данные ZIP')
                    output=decoder.decompress(pending,min(65536,item.file_size-count+1))
                    consume(output)
                    if decoder.unused_data:
                        raise ValueError('Лишние сжатые данные ZIP')
                    pending=decoder.unconsumed_tail
            while not decoder.eof:
                output=decoder.decompress(b'',min(65536,item.file_size-count+1))
                if not output:break
                consume(output)
            if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                raise ValueError('Незавершённый поток DEFLATE ZIP')
        except zlib.error as exc:
            raise ValueError('Некорректный поток DEFLATE ZIP') from exc
    else:
        raise ValueError('Неподдерживаемое сжатие ZIP')
    if count!=item.file_size or crc!=item.CRC:
        raise ValueError('Несогласованный размер или CRC ZIP')
    return digest.hexdigest()


def file_signature(info):
    if not stat.S_ISREG(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:
        raise ValueError('Требуется обычный файл без перенаправления')
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)


def read_bounded_file(path,limit,oversize='Превышен размер файла'):
    """Read a stable regular file, with cancellation and bounded allocation."""
    from cancellation import checkpoint
    checkpoint()
    path=Path(path)
    initial=file_signature(path.lstat())
    if initial[2]>limit:
        raise ValueError(oversize)
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_NOFOLLOW',0)
    descriptor=os.open(path,flags)
    with os.fdopen(descriptor,'rb') as handle:
        if file_signature(os.fstat(handle.fileno()))!=initial:
            raise ValueError('Файл заменён до чтения')
        raw=bytearray()
        while True:
            checkpoint()
            chunk=handle.read(min(65536,limit+1-len(raw)))
            if not chunk:break
            raw.extend(chunk)
            if len(raw)>limit:
                raise ValueError(oversize)
        if len(raw)!=initial[2] or file_signature(os.fstat(handle.fileno()))!=initial:
            raise ValueError('Файл изменился во время чтения')
        if file_signature(path.lstat())!=initial:
            raise ValueError('Файл заменён во время чтения')
    checkpoint()
    return bytes(raw)


MAX_LOCK_BYTES=8_000_000


def lock_project_version(raw):
    """Read canonical uv-generated self-package header; not a general TOML parser."""
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_LOCK_BYTES:raise ValueError('Некорректный размер uv.lock')
    text=raw.decode('utf-8')
    sections=re.split(r'(?m)^\[\[package\]\][ \t]*\r?
    """Verify exact source-manifest membership; hash names, lengths and contents."""
    import json
    from cancellation import checkpoint
    prefix='dns-checker/'
    members={i.filename[len(prefix):]:i for i in infos if not i.is_dir()}
    manifest=members.get('test-source-files.txt')
    if manifest is None or manifest.file_size>262144 or 'uv.lock' not in members:
        raise ValueError('Нет манифеста исходников или uv.lock')
    if not 1<=members['uv.lock'].file_size<=MAX_LOCK_BYTES:raise ValueError('Некорректный размер uv.lock')
    lock_version=lock_project_version(z.read(members['uv.lock']))
    if lock_version!=expected_version:raise ValueError('Несовпадение версии uv.lock')
    raw=z.read(manifest)
    declared=raw.decode('utf-8').splitlines()
    if not declared or len(declared)>1999 or len(set(declared))!=len(declared) or 'uv.lock' in declared or 'test-source-files.txt' not in declared:
        raise ValueError('Некорректный манифест исходников')
    if set(declared)|{'uv.lock'}!=set(members):
        raise ValueError('Манифест исходников не соответствует файлам ZIP')
    records=[]
    for name,info in sorted(members.items()):
        checkpoint()
        if unicodedata.normalize('NFC',name)!=name:raise ValueError('Неканоническое имя исходника')
        records.append([name,info.file_size,hashes[info.filename]])
    encoded=json.dumps(records,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    checkpoint()
    return {'SourceManifestVerified':True,'SourceManifestSHA256':hashlib.sha256(raw).hexdigest(),
            'SourceTreeSHA256':hashlib.sha256(encoded).hexdigest(),'SourceFiles':len(records),'LockProjectVersion':lock_version}


def verify(path,expected=None,*,source=False):
    from cancellation import checkpoint
    checkpoint()
    if type(source) is not bool:raise ValueError('source must be bool')
    path=Path(path)
    raw=read_bounded_file(path,50_000_000,'Слишком большой архив')
    digest=hashlib.sha256(raw).hexdigest()
    checkpoint()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or digest!=expected.lower()):raise ValueError('SHA256 не совпадает')
    names=set(); files=set(); directories=set(); spellings={}; total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        if not 1<=len(infos)<=2000:raise ValueError('Некорректное число файлов')
        bounds=check_layout(raw,z,infos)
        for item in infos:
            checkpoint()
            if item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('Неподдерживаемое сжатие ZIP')
            name=item.filename;parts=PurePosixPath(name).parts
            if item.orig_filename!=name or item.flag_bits & 1:raise ValueError("Недопустимое имя или шифрование ZIP")
            if not parts or parts[0]!='dns-checker' or any(x in ('..','.') for x in name.split('/')) or '\\' in name or ':' in name or name.startswith('/') or not name.isprintable():raise ValueError('Небезопасный путь ZIP')
            norm=unicodedata.normalize('NFC',name.rstrip('/')).casefold()
            # На Windows два разных написания одного родительского каталога
            # могут сливаться даже при различных конечных именах файлов.
            for i in range(1,len(parts)+1):
                actual='/'.join(parts[:i]);key=unicodedata.normalize('NFC',actual).casefold()
                if key in spellings and spellings[key]!=actual:raise ValueError('Коллизия имени каталога ZIP')
                spellings[key]=actual
            parents={unicodedata.normalize('NFC','/'.join(parts[:i])).casefold() for i in range(1,len(parts))}
            if parents & files or (not item.is_dir() and norm in directories):raise ValueError('Конфликт файла и каталога ZIP')
            directories.update(parents)
            (directories if item.is_dir() else files).add(norm)
            if norm in names:raise ValueError('Повторяющийся путь ZIP')
            names.add(norm)
            if any(x.casefold() in ('.git','.venv','.venv-test','.test-results','.tools','data','reports','config.local.json','.env','__pycache__','.pytest_cache','dist','build') or x.casefold().startswith('.env.') for x in parts):raise ValueError('Локальные данные в публичном архиве')
            if stat.S_IFMT(item.external_attr>>16) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('Специальный файл в ZIP')
            if stat.S_IFMT(item.external_attr>>16)==stat.S_IFDIR and not item.is_dir():raise ValueError('Некорректный каталог ZIP')
            if item.is_dir() and (item.file_size or stat.S_IFMT(item.external_attr>>16)==stat.S_IFREG):raise ValueError('Данные или тип файла в записи каталога ZIP')
            if item.external_attr & 0x400 or item.external_attr & 0x10 and not item.is_dir():raise ValueError('Недопустимые атрибуты Windows ZIP')
            if any(x.rstrip(' .')!=x or any(c in '<>"|?*' for c in x) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',x.split('.')[0].rstrip(' ')) for x in parts):raise ValueError('Небезопасное имя Windows')
            if any(x.lower().endswith(('.pem','.key','.p12','.pfx','.sqlite','.sqlite-wal','.sqlite-shm','.sqlite3','.sqlite3-wal','.sqlite3-shm','.db','.db-wal','.db-shm','.pyc','.schedule.lock')) for x in parts):raise ValueError('Локальный ключ или база в публичном ZIP')
            if '//' in name:raise ValueError('Неоднозначный путь ZIP')
            if any(len(x.encode('utf-16-le'))//2>255 or len(x.encode('utf-8'))>255 for x in parts):raise ValueError('Слишком длинный компонент пути ZIP')
            total+=item.file_size
            if total>100_000_000:raise ValueError('Превышен размер распакованных файлов')
        if not {'dns-checker/check_dns.py','dns-checker/pyproject.toml','dns-checker/config.json','dns-checker/README.md'}<={i.filename for i in infos if not i.is_dir()}:raise ValueError('Нет основных файлов')
        hashes={}
        for item in infos:
            checkpoint()
            hashes[item.filename]=check_member(raw,item,*bounds[item.header_offset])
        text=z.read('dns-checker/check_dns.py').decode('utf-8');project=z.read('dns-checker/pyproject.toml').decode('utf-8')
        versions=re.findall(r"(?m)^VERSION[ \t]*=[ \t]*'([0-9]+\.[0-9]+\.[0-9]+)'[ \t]*\r?$",text)
        declared=re.findall(r'(?m)^version[ \t]*=[ \t]*"([0-9]+\.[0-9]+\.[0-9]+)"[ \t]*\r?$',project)
        if len(versions)!=1 or len(declared)!=1 or versions!=declared or not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',versions[0]):raise ValueError('Несовпадение или неоднозначность версий')
        inventory=source_inventory(z,infos,hashes,versions[0]) if source else {}
    checkpoint()
    return {'Status':'OK','Version':versions[0],'SHA256':digest,'Entries':len(infos),'Bytes':len(raw),'UncompressedBytes':total,'HashVerified':expected is not None,**inventory}


def main():
    import json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('zip',type=Path);p.add_argument('--sha256');p.add_argument('--source',action='store_true');a=p.parse_args()
    try:print(json.dumps(verify(a.zip,a.sha256,source=a.source),ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,RuntimeError,NotImplementedError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
,text)
    found=[]
    for section in sections[1:]:
        checkpoint()
        head=re.split(r'(?m)^\[package\.',section,maxsplit=1)[0]
        names=re.findall(r'(?m)^name[ \t]*=[ \t]*"([^"\r\n]+)"[ \t]*\r?
    """Verify exact source-manifest membership; hash names, lengths and contents."""
    import json
    from cancellation import checkpoint
    prefix='dns-checker/'
    members={i.filename[len(prefix):]:i for i in infos if not i.is_dir()}
    manifest=members.get('test-source-files.txt')
    if manifest is None or manifest.file_size>262144 or 'uv.lock' not in members:
        raise ValueError('Нет манифеста исходников или uv.lock')
    if not members['uv.lock'].file_size:raise ValueError('Пустой uv.lock')
    raw=z.read(manifest)
    declared=raw.decode('utf-8').splitlines()
    if not declared or len(declared)>1999 or len(set(declared))!=len(declared) or 'uv.lock' in declared or 'test-source-files.txt' not in declared:
        raise ValueError('Некорректный манифест исходников')
    if set(declared)|{'uv.lock'}!=set(members):
        raise ValueError('Манифест исходников не соответствует файлам ZIP')
    records=[]
    for name,info in sorted(members.items()):
        checkpoint()
        if unicodedata.normalize('NFC',name)!=name:raise ValueError('Неканоническое имя исходника')
        records.append([name,info.file_size,hashes[info.filename]])
    encoded=json.dumps(records,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    checkpoint()
    return {'SourceManifestVerified':True,'SourceManifestSHA256':hashlib.sha256(raw).hexdigest(),
            'SourceTreeSHA256':hashlib.sha256(encoded).hexdigest(),'SourceFiles':len(records)}


def verify(path,expected=None,*,source=False):
    from cancellation import checkpoint
    checkpoint()
    if type(source) is not bool:raise ValueError('source must be bool')
    path=Path(path)
    raw=read_bounded_file(path,50_000_000,'Слишком большой архив')
    digest=hashlib.sha256(raw).hexdigest()
    checkpoint()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or digest!=expected.lower()):raise ValueError('SHA256 не совпадает')
    names=set(); files=set(); directories=set(); spellings={}; total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        if not 1<=len(infos)<=2000:raise ValueError('Некорректное число файлов')
        bounds=check_layout(raw,z,infos)
        for item in infos:
            checkpoint()
            if item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('Неподдерживаемое сжатие ZIP')
            name=item.filename;parts=PurePosixPath(name).parts
            if item.orig_filename!=name or item.flag_bits & 1:raise ValueError("Недопустимое имя или шифрование ZIP")
            if not parts or parts[0]!='dns-checker' or any(x in ('..','.') for x in name.split('/')) or '\\' in name or ':' in name or name.startswith('/') or not name.isprintable():raise ValueError('Небезопасный путь ZIP')
            norm=unicodedata.normalize('NFC',name.rstrip('/')).casefold()
            # На Windows два разных написания одного родительского каталога
            # могут сливаться даже при различных конечных именах файлов.
            for i in range(1,len(parts)+1):
                actual='/'.join(parts[:i]);key=unicodedata.normalize('NFC',actual).casefold()
                if key in spellings and spellings[key]!=actual:raise ValueError('Коллизия имени каталога ZIP')
                spellings[key]=actual
            parents={unicodedata.normalize('NFC','/'.join(parts[:i])).casefold() for i in range(1,len(parts))}
            if parents & files or (not item.is_dir() and norm in directories):raise ValueError('Конфликт файла и каталога ZIP')
            directories.update(parents)
            (directories if item.is_dir() else files).add(norm)
            if norm in names:raise ValueError('Повторяющийся путь ZIP')
            names.add(norm)
            if any(x.casefold() in ('.git','.venv','.venv-test','.test-results','.tools','data','reports','config.local.json','.env','__pycache__','.pytest_cache','dist','build') or x.casefold().startswith('.env.') for x in parts):raise ValueError('Локальные данные в публичном архиве')
            if stat.S_IFMT(item.external_attr>>16) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('Специальный файл в ZIP')
            if stat.S_IFMT(item.external_attr>>16)==stat.S_IFDIR and not item.is_dir():raise ValueError('Некорректный каталог ZIP')
            if item.is_dir() and (item.file_size or stat.S_IFMT(item.external_attr>>16)==stat.S_IFREG):raise ValueError('Данные или тип файла в записи каталога ZIP')
            if item.external_attr & 0x400 or item.external_attr & 0x10 and not item.is_dir():raise ValueError('Недопустимые атрибуты Windows ZIP')
            if any(x.rstrip(' .')!=x or any(c in '<>"|?*' for c in x) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',x.split('.')[0].rstrip(' ')) for x in parts):raise ValueError('Небезопасное имя Windows')
            if any(x.lower().endswith(('.pem','.key','.p12','.pfx','.sqlite','.sqlite-wal','.sqlite-shm','.sqlite3','.sqlite3-wal','.sqlite3-shm','.db','.db-wal','.db-shm','.pyc','.schedule.lock')) for x in parts):raise ValueError('Локальный ключ или база в публичном ZIP')
            if '//' in name:raise ValueError('Неоднозначный путь ZIP')
            if any(len(x.encode('utf-16-le'))//2>255 or len(x.encode('utf-8'))>255 for x in parts):raise ValueError('Слишком длинный компонент пути ZIP')
            total+=item.file_size
            if total>100_000_000:raise ValueError('Превышен размер распакованных файлов')
        if not {'dns-checker/check_dns.py','dns-checker/pyproject.toml','dns-checker/config.json','dns-checker/README.md'}<={i.filename for i in infos if not i.is_dir()}:raise ValueError('Нет основных файлов')
        hashes={}
        for item in infos:
            checkpoint()
            hashes[item.filename]=check_member(raw,item,*bounds[item.header_offset])
        text=z.read('dns-checker/check_dns.py').decode('utf-8');project=z.read('dns-checker/pyproject.toml').decode('utf-8')
        versions=re.findall(r"(?m)^VERSION[ \t]*=[ \t]*'([0-9]+\.[0-9]+\.[0-9]+)'[ \t]*\r?$",text)
        declared=re.findall(r'(?m)^version[ \t]*=[ \t]*"([0-9]+\.[0-9]+\.[0-9]+)"[ \t]*\r?$',project)
        if len(versions)!=1 or len(declared)!=1 or versions!=declared or not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',versions[0]):raise ValueError('Несовпадение или неоднозначность версий')
        inventory=source_inventory(z,infos,hashes) if source else {}
    checkpoint()
    return {'Status':'OK','Version':versions[0],'SHA256':digest,'Entries':len(infos),'Bytes':len(raw),'UncompressedBytes':total,'HashVerified':expected is not None,**inventory}


def main():
    import json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('zip',type=Path);p.add_argument('--sha256');p.add_argument('--source',action='store_true');a=p.parse_args()
    try:print(json.dumps(verify(a.zip,a.sha256,source=a.source),ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,RuntimeError,NotImplementedError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
,head)
        if 'dns-checker' not in names:continue
        versions=re.findall(r'(?m)^version[ \t]*=[ \t]*"([^"\r\n]+)"[ \t]*\r?
    """Verify exact source-manifest membership; hash names, lengths and contents."""
    import json
    from cancellation import checkpoint
    prefix='dns-checker/'
    members={i.filename[len(prefix):]:i for i in infos if not i.is_dir()}
    manifest=members.get('test-source-files.txt')
    if manifest is None or manifest.file_size>262144 or 'uv.lock' not in members:
        raise ValueError('Нет манифеста исходников или uv.lock')
    if not members['uv.lock'].file_size:raise ValueError('Пустой uv.lock')
    raw=z.read(manifest)
    declared=raw.decode('utf-8').splitlines()
    if not declared or len(declared)>1999 or len(set(declared))!=len(declared) or 'uv.lock' in declared or 'test-source-files.txt' not in declared:
        raise ValueError('Некорректный манифест исходников')
    if set(declared)|{'uv.lock'}!=set(members):
        raise ValueError('Манифест исходников не соответствует файлам ZIP')
    records=[]
    for name,info in sorted(members.items()):
        checkpoint()
        if unicodedata.normalize('NFC',name)!=name:raise ValueError('Неканоническое имя исходника')
        records.append([name,info.file_size,hashes[info.filename]])
    encoded=json.dumps(records,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    checkpoint()
    return {'SourceManifestVerified':True,'SourceManifestSHA256':hashlib.sha256(raw).hexdigest(),
            'SourceTreeSHA256':hashlib.sha256(encoded).hexdigest(),'SourceFiles':len(records)}


def verify(path,expected=None,*,source=False):
    from cancellation import checkpoint
    checkpoint()
    if type(source) is not bool:raise ValueError('source must be bool')
    path=Path(path)
    raw=read_bounded_file(path,50_000_000,'Слишком большой архив')
    digest=hashlib.sha256(raw).hexdigest()
    checkpoint()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or digest!=expected.lower()):raise ValueError('SHA256 не совпадает')
    names=set(); files=set(); directories=set(); spellings={}; total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        if not 1<=len(infos)<=2000:raise ValueError('Некорректное число файлов')
        bounds=check_layout(raw,z,infos)
        for item in infos:
            checkpoint()
            if item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('Неподдерживаемое сжатие ZIP')
            name=item.filename;parts=PurePosixPath(name).parts
            if item.orig_filename!=name or item.flag_bits & 1:raise ValueError("Недопустимое имя или шифрование ZIP")
            if not parts or parts[0]!='dns-checker' or any(x in ('..','.') for x in name.split('/')) or '\\' in name or ':' in name or name.startswith('/') or not name.isprintable():raise ValueError('Небезопасный путь ZIP')
            norm=unicodedata.normalize('NFC',name.rstrip('/')).casefold()
            # На Windows два разных написания одного родительского каталога
            # могут сливаться даже при различных конечных именах файлов.
            for i in range(1,len(parts)+1):
                actual='/'.join(parts[:i]);key=unicodedata.normalize('NFC',actual).casefold()
                if key in spellings and spellings[key]!=actual:raise ValueError('Коллизия имени каталога ZIP')
                spellings[key]=actual
            parents={unicodedata.normalize('NFC','/'.join(parts[:i])).casefold() for i in range(1,len(parts))}
            if parents & files or (not item.is_dir() and norm in directories):raise ValueError('Конфликт файла и каталога ZIP')
            directories.update(parents)
            (directories if item.is_dir() else files).add(norm)
            if norm in names:raise ValueError('Повторяющийся путь ZIP')
            names.add(norm)
            if any(x.casefold() in ('.git','.venv','.venv-test','.test-results','.tools','data','reports','config.local.json','.env','__pycache__','.pytest_cache','dist','build') or x.casefold().startswith('.env.') for x in parts):raise ValueError('Локальные данные в публичном архиве')
            if stat.S_IFMT(item.external_attr>>16) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('Специальный файл в ZIP')
            if stat.S_IFMT(item.external_attr>>16)==stat.S_IFDIR and not item.is_dir():raise ValueError('Некорректный каталог ZIP')
            if item.is_dir() and (item.file_size or stat.S_IFMT(item.external_attr>>16)==stat.S_IFREG):raise ValueError('Данные или тип файла в записи каталога ZIP')
            if item.external_attr & 0x400 or item.external_attr & 0x10 and not item.is_dir():raise ValueError('Недопустимые атрибуты Windows ZIP')
            if any(x.rstrip(' .')!=x or any(c in '<>"|?*' for c in x) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',x.split('.')[0].rstrip(' ')) for x in parts):raise ValueError('Небезопасное имя Windows')
            if any(x.lower().endswith(('.pem','.key','.p12','.pfx','.sqlite','.sqlite-wal','.sqlite-shm','.sqlite3','.sqlite3-wal','.sqlite3-shm','.db','.db-wal','.db-shm','.pyc','.schedule.lock')) for x in parts):raise ValueError('Локальный ключ или база в публичном ZIP')
            if '//' in name:raise ValueError('Неоднозначный путь ZIP')
            if any(len(x.encode('utf-16-le'))//2>255 or len(x.encode('utf-8'))>255 for x in parts):raise ValueError('Слишком длинный компонент пути ZIP')
            total+=item.file_size
            if total>100_000_000:raise ValueError('Превышен размер распакованных файлов')
        if not {'dns-checker/check_dns.py','dns-checker/pyproject.toml','dns-checker/config.json','dns-checker/README.md'}<={i.filename for i in infos if not i.is_dir()}:raise ValueError('Нет основных файлов')
        hashes={}
        for item in infos:
            checkpoint()
            hashes[item.filename]=check_member(raw,item,*bounds[item.header_offset])
        text=z.read('dns-checker/check_dns.py').decode('utf-8');project=z.read('dns-checker/pyproject.toml').decode('utf-8')
        versions=re.findall(r"(?m)^VERSION[ \t]*=[ \t]*'([0-9]+\.[0-9]+\.[0-9]+)'[ \t]*\r?$",text)
        declared=re.findall(r'(?m)^version[ \t]*=[ \t]*"([0-9]+\.[0-9]+\.[0-9]+)"[ \t]*\r?$',project)
        if len(versions)!=1 or len(declared)!=1 or versions!=declared or not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',versions[0]):raise ValueError('Несовпадение или неоднозначность версий')
        inventory=source_inventory(z,infos,hashes) if source else {}
    checkpoint()
    return {'Status':'OK','Version':versions[0],'SHA256':digest,'Entries':len(infos),'Bytes':len(raw),'UncompressedBytes':total,'HashVerified':expected is not None,**inventory}


def main():
    import json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('zip',type=Path);p.add_argument('--sha256');p.add_argument('--source',action='store_true');a=p.parse_args()
    try:print(json.dumps(verify(a.zip,a.sha256,source=a.source),ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,RuntimeError,NotImplementedError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
,head)
        sources=re.findall(r'(?m)^source[ \t]*=[ \t]*(.+?)\r?
    """Verify exact source-manifest membership; hash names, lengths and contents."""
    import json
    from cancellation import checkpoint
    prefix='dns-checker/'
    members={i.filename[len(prefix):]:i for i in infos if not i.is_dir()}
    manifest=members.get('test-source-files.txt')
    if manifest is None or manifest.file_size>262144 or 'uv.lock' not in members:
        raise ValueError('Нет манифеста исходников или uv.lock')
    if not members['uv.lock'].file_size:raise ValueError('Пустой uv.lock')
    raw=z.read(manifest)
    declared=raw.decode('utf-8').splitlines()
    if not declared or len(declared)>1999 or len(set(declared))!=len(declared) or 'uv.lock' in declared or 'test-source-files.txt' not in declared:
        raise ValueError('Некорректный манифест исходников')
    if set(declared)|{'uv.lock'}!=set(members):
        raise ValueError('Манифест исходников не соответствует файлам ZIP')
    records=[]
    for name,info in sorted(members.items()):
        checkpoint()
        if unicodedata.normalize('NFC',name)!=name:raise ValueError('Неканоническое имя исходника')
        records.append([name,info.file_size,hashes[info.filename]])
    encoded=json.dumps(records,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    checkpoint()
    return {'SourceManifestVerified':True,'SourceManifestSHA256':hashlib.sha256(raw).hexdigest(),
            'SourceTreeSHA256':hashlib.sha256(encoded).hexdigest(),'SourceFiles':len(records)}


def verify(path,expected=None,*,source=False):
    from cancellation import checkpoint
    checkpoint()
    if type(source) is not bool:raise ValueError('source must be bool')
    path=Path(path)
    raw=read_bounded_file(path,50_000_000,'Слишком большой архив')
    digest=hashlib.sha256(raw).hexdigest()
    checkpoint()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or digest!=expected.lower()):raise ValueError('SHA256 не совпадает')
    names=set(); files=set(); directories=set(); spellings={}; total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        if not 1<=len(infos)<=2000:raise ValueError('Некорректное число файлов')
        bounds=check_layout(raw,z,infos)
        for item in infos:
            checkpoint()
            if item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('Неподдерживаемое сжатие ZIP')
            name=item.filename;parts=PurePosixPath(name).parts
            if item.orig_filename!=name or item.flag_bits & 1:raise ValueError("Недопустимое имя или шифрование ZIP")
            if not parts or parts[0]!='dns-checker' or any(x in ('..','.') for x in name.split('/')) or '\\' in name or ':' in name or name.startswith('/') or not name.isprintable():raise ValueError('Небезопасный путь ZIP')
            norm=unicodedata.normalize('NFC',name.rstrip('/')).casefold()
            # На Windows два разных написания одного родительского каталога
            # могут сливаться даже при различных конечных именах файлов.
            for i in range(1,len(parts)+1):
                actual='/'.join(parts[:i]);key=unicodedata.normalize('NFC',actual).casefold()
                if key in spellings and spellings[key]!=actual:raise ValueError('Коллизия имени каталога ZIP')
                spellings[key]=actual
            parents={unicodedata.normalize('NFC','/'.join(parts[:i])).casefold() for i in range(1,len(parts))}
            if parents & files or (not item.is_dir() and norm in directories):raise ValueError('Конфликт файла и каталога ZIP')
            directories.update(parents)
            (directories if item.is_dir() else files).add(norm)
            if norm in names:raise ValueError('Повторяющийся путь ZIP')
            names.add(norm)
            if any(x.casefold() in ('.git','.venv','.venv-test','.test-results','.tools','data','reports','config.local.json','.env','__pycache__','.pytest_cache','dist','build') or x.casefold().startswith('.env.') for x in parts):raise ValueError('Локальные данные в публичном архиве')
            if stat.S_IFMT(item.external_attr>>16) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('Специальный файл в ZIP')
            if stat.S_IFMT(item.external_attr>>16)==stat.S_IFDIR and not item.is_dir():raise ValueError('Некорректный каталог ZIP')
            if item.is_dir() and (item.file_size or stat.S_IFMT(item.external_attr>>16)==stat.S_IFREG):raise ValueError('Данные или тип файла в записи каталога ZIP')
            if item.external_attr & 0x400 or item.external_attr & 0x10 and not item.is_dir():raise ValueError('Недопустимые атрибуты Windows ZIP')
            if any(x.rstrip(' .')!=x or any(c in '<>"|?*' for c in x) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',x.split('.')[0].rstrip(' ')) for x in parts):raise ValueError('Небезопасное имя Windows')
            if any(x.lower().endswith(('.pem','.key','.p12','.pfx','.sqlite','.sqlite-wal','.sqlite-shm','.sqlite3','.sqlite3-wal','.sqlite3-shm','.db','.db-wal','.db-shm','.pyc','.schedule.lock')) for x in parts):raise ValueError('Локальный ключ или база в публичном ZIP')
            if '//' in name:raise ValueError('Неоднозначный путь ZIP')
            if any(len(x.encode('utf-16-le'))//2>255 or len(x.encode('utf-8'))>255 for x in parts):raise ValueError('Слишком длинный компонент пути ZIP')
            total+=item.file_size
            if total>100_000_000:raise ValueError('Превышен размер распакованных файлов')
        if not {'dns-checker/check_dns.py','dns-checker/pyproject.toml','dns-checker/config.json','dns-checker/README.md'}<={i.filename for i in infos if not i.is_dir()}:raise ValueError('Нет основных файлов')
        hashes={}
        for item in infos:
            checkpoint()
            hashes[item.filename]=check_member(raw,item,*bounds[item.header_offset])
        text=z.read('dns-checker/check_dns.py').decode('utf-8');project=z.read('dns-checker/pyproject.toml').decode('utf-8')
        versions=re.findall(r"(?m)^VERSION[ \t]*=[ \t]*'([0-9]+\.[0-9]+\.[0-9]+)'[ \t]*\r?$",text)
        declared=re.findall(r'(?m)^version[ \t]*=[ \t]*"([0-9]+\.[0-9]+\.[0-9]+)"[ \t]*\r?$',project)
        if len(versions)!=1 or len(declared)!=1 or versions!=declared or not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',versions[0]):raise ValueError('Несовпадение или неоднозначность версий')
        inventory=source_inventory(z,infos,hashes) if source else {}
    checkpoint()
    return {'Status':'OK','Version':versions[0],'SHA256':digest,'Entries':len(infos),'Bytes':len(raw),'UncompressedBytes':total,'HashVerified':expected is not None,**inventory}


def main():
    import json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('zip',type=Path);p.add_argument('--sha256');p.add_argument('--source',action='store_true');a=p.parse_args()
    try:print(json.dumps(verify(a.zip,a.sha256,source=a.source),ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,RuntimeError,NotImplementedError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
,head)
        if names!=['dns-checker'] or len(versions)!=1 or len(sources)!=1 or not re.fullmatch(r'\{[ \t]*virtual[ \t]*=[ \t]*"\."[ \t]*\}[ \t]*',sources[0]):
            raise ValueError('Неоднозначная запись проекта uv.lock')
        found.append(versions[0])
    if len(found)!=1:raise ValueError('Требуется одна запись проекта uv.lock')
    if not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',found[0]):
        raise ValueError('Некорректная версия uv.lock')
    checkpoint()
    return found[0]


def source_inventory(z,infos,hashes,expected_version):
    """Verify exact source-manifest membership; hash names, lengths and contents."""
    import json
    from cancellation import checkpoint
    prefix='dns-checker/'
    members={i.filename[len(prefix):]:i for i in infos if not i.is_dir()}
    manifest=members.get('test-source-files.txt')
    if manifest is None or manifest.file_size>262144 or 'uv.lock' not in members:
        raise ValueError('Нет манифеста исходников или uv.lock')
    if not members['uv.lock'].file_size:raise ValueError('Пустой uv.lock')
    raw=z.read(manifest)
    declared=raw.decode('utf-8').splitlines()
    if not declared or len(declared)>1999 or len(set(declared))!=len(declared) or 'uv.lock' in declared or 'test-source-files.txt' not in declared:
        raise ValueError('Некорректный манифест исходников')
    if set(declared)|{'uv.lock'}!=set(members):
        raise ValueError('Манифест исходников не соответствует файлам ZIP')
    records=[]
    for name,info in sorted(members.items()):
        checkpoint()
        if unicodedata.normalize('NFC',name)!=name:raise ValueError('Неканоническое имя исходника')
        records.append([name,info.file_size,hashes[info.filename]])
    encoded=json.dumps(records,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    checkpoint()
    return {'SourceManifestVerified':True,'SourceManifestSHA256':hashlib.sha256(raw).hexdigest(),
            'SourceTreeSHA256':hashlib.sha256(encoded).hexdigest(),'SourceFiles':len(records)}


def verify(path,expected=None,*,source=False):
    from cancellation import checkpoint
    checkpoint()
    if type(source) is not bool:raise ValueError('source must be bool')
    path=Path(path)
    raw=read_bounded_file(path,50_000_000,'Слишком большой архив')
    digest=hashlib.sha256(raw).hexdigest()
    checkpoint()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or digest!=expected.lower()):raise ValueError('SHA256 не совпадает')
    names=set(); files=set(); directories=set(); spellings={}; total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        if not 1<=len(infos)<=2000:raise ValueError('Некорректное число файлов')
        bounds=check_layout(raw,z,infos)
        for item in infos:
            checkpoint()
            if item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('Неподдерживаемое сжатие ZIP')
            name=item.filename;parts=PurePosixPath(name).parts
            if item.orig_filename!=name or item.flag_bits & 1:raise ValueError("Недопустимое имя или шифрование ZIP")
            if not parts or parts[0]!='dns-checker' or any(x in ('..','.') for x in name.split('/')) or '\\' in name or ':' in name or name.startswith('/') or not name.isprintable():raise ValueError('Небезопасный путь ZIP')
            norm=unicodedata.normalize('NFC',name.rstrip('/')).casefold()
            # На Windows два разных написания одного родительского каталога
            # могут сливаться даже при различных конечных именах файлов.
            for i in range(1,len(parts)+1):
                actual='/'.join(parts[:i]);key=unicodedata.normalize('NFC',actual).casefold()
                if key in spellings and spellings[key]!=actual:raise ValueError('Коллизия имени каталога ZIP')
                spellings[key]=actual
            parents={unicodedata.normalize('NFC','/'.join(parts[:i])).casefold() for i in range(1,len(parts))}
            if parents & files or (not item.is_dir() and norm in directories):raise ValueError('Конфликт файла и каталога ZIP')
            directories.update(parents)
            (directories if item.is_dir() else files).add(norm)
            if norm in names:raise ValueError('Повторяющийся путь ZIP')
            names.add(norm)
            if any(x.casefold() in ('.git','.venv','.venv-test','.test-results','.tools','data','reports','config.local.json','.env','__pycache__','.pytest_cache','dist','build') or x.casefold().startswith('.env.') for x in parts):raise ValueError('Локальные данные в публичном архиве')
            if stat.S_IFMT(item.external_attr>>16) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('Специальный файл в ZIP')
            if stat.S_IFMT(item.external_attr>>16)==stat.S_IFDIR and not item.is_dir():raise ValueError('Некорректный каталог ZIP')
            if item.is_dir() and (item.file_size or stat.S_IFMT(item.external_attr>>16)==stat.S_IFREG):raise ValueError('Данные или тип файла в записи каталога ZIP')
            if item.external_attr & 0x400 or item.external_attr & 0x10 and not item.is_dir():raise ValueError('Недопустимые атрибуты Windows ZIP')
            if any(x.rstrip(' .')!=x or any(c in '<>"|?*' for c in x) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',x.split('.')[0].rstrip(' ')) for x in parts):raise ValueError('Небезопасное имя Windows')
            if any(x.lower().endswith(('.pem','.key','.p12','.pfx','.sqlite','.sqlite-wal','.sqlite-shm','.sqlite3','.sqlite3-wal','.sqlite3-shm','.db','.db-wal','.db-shm','.pyc','.schedule.lock')) for x in parts):raise ValueError('Локальный ключ или база в публичном ZIP')
            if '//' in name:raise ValueError('Неоднозначный путь ZIP')
            if any(len(x.encode('utf-16-le'))//2>255 or len(x.encode('utf-8'))>255 for x in parts):raise ValueError('Слишком длинный компонент пути ZIP')
            total+=item.file_size
            if total>100_000_000:raise ValueError('Превышен размер распакованных файлов')
        if not {'dns-checker/check_dns.py','dns-checker/pyproject.toml','dns-checker/config.json','dns-checker/README.md'}<={i.filename for i in infos if not i.is_dir()}:raise ValueError('Нет основных файлов')
        hashes={}
        for item in infos:
            checkpoint()
            hashes[item.filename]=check_member(raw,item,*bounds[item.header_offset])
        text=z.read('dns-checker/check_dns.py').decode('utf-8');project=z.read('dns-checker/pyproject.toml').decode('utf-8')
        versions=re.findall(r"(?m)^VERSION[ \t]*=[ \t]*'([0-9]+\.[0-9]+\.[0-9]+)'[ \t]*\r?$",text)
        declared=re.findall(r'(?m)^version[ \t]*=[ \t]*"([0-9]+\.[0-9]+\.[0-9]+)"[ \t]*\r?$',project)
        if len(versions)!=1 or len(declared)!=1 or versions!=declared or not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',versions[0]):raise ValueError('Несовпадение или неоднозначность версий')
        inventory=source_inventory(z,infos,hashes) if source else {}
    checkpoint()
    return {'Status':'OK','Version':versions[0],'SHA256':digest,'Entries':len(infos),'Bytes':len(raw),'UncompressedBytes':total,'HashVerified':expected is not None,**inventory}


def main():
    import json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('zip',type=Path);p.add_argument('--sha256');p.add_argument('--source',action='store_true');a=p.parse_args()
    try:print(json.dumps(verify(a.zip,a.sha256,source=a.source),ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,RuntimeError,NotImplementedError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
