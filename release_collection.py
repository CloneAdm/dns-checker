"""Проверка манифеста накопительных релизов и каждого публичного ZIP."""
import argparse
import json
import hashlib
import hmac
import re
import zipfile
from pathlib import Path
from strict_json import loads
from release_verify import verify,read_bounded_file

MAX_COLLECTION_BYTES=500_000_000


def check(manifest,expected=None):
    from cancellation import checkpoint
    checkpoint()
    manifest=Path(manifest)
    raw=read_bounded_file(manifest,1_000_000,'Манифест слишком большой')
    digest=hashlib.sha256(raw).hexdigest()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or not hmac.compare_digest(digest,expected.lower())):raise ValueError('SHA256 манифеста не совпадает')
    data=loads(raw.decode('utf-8-sig'))
    rows=data.get('releases') if isinstance(data,dict) else None
    if not isinstance(rows,list) or not 1<=len(rows)<=100:raise ValueError('Некорректный список релизов')
    def version(value):
        if not isinstance(value,str) or not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',value):raise ValueError('Некорректная версия')
        return tuple(map(int,value.split('.')))
    previous=version(data.get('base'));results=[]
    pending=[];total_bytes=0
    for row in rows:
        checkpoint()
        if not isinstance(row,dict):raise ValueError('Некорректная строка манифеста')
        v=row.get('version');current=version(v)
        if current<=previous:raise ValueError('Нарушен порядок релизов')
        archive_name=f'dns-checker-public-v{v}.zip'
        if row.get('archive')!=archive_name or not isinstance(row.get('sha256'),str) or not re.fullmatch('[0-9a-fA-F]{64}',row['sha256']) or type(row.get('bytes')) is not int or not 1<=row['bytes']<=50_000_000:raise ValueError('Некорректный архив, размер или SHA256')
        total_bytes+=row['bytes']
        if total_bytes>MAX_COLLECTION_BYTES:raise ValueError('Превышен суммарный размер коллекции')
        pending.append((v,archive_name,row));previous=current
    if data.get('latest')!=rows[-1]['version']:raise ValueError('Некорректная последняя версия')
    for v,archive_name,row in pending:
        checkpoint()
        result=verify(manifest.parent/archive_name,row['sha256'])
        checkpoint()
        if result['Version']!=v or result['Bytes']!=row['bytes'] or not hmac.compare_digest(result['SHA256'],row['sha256'].lower()):raise ValueError('Архив не соответствует манифесту')
        results.append({'Version':v,'SHA256':result['SHA256']})
    checkpoint()
    return {'Status':'OK','TotalBytes':total_bytes,'Verified':len(results),'ManifestSHA256':digest,'ManifestHashVerified':expected is not None,'Releases':results,'Note':'Проверка структуры и хешей; подлинность требует независимо доверенного манифеста.'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('manifest',type=Path);p.add_argument('--sha256');a=p.parse_args()
    try:print(json.dumps(check(a.manifest,a.sha256),ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,RuntimeError,NotImplementedError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
