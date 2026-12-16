"""Проверка манифеста накопительных релизов и каждого публичного ZIP."""
import argparse
import json
import hashlib
import hmac
import re
import zipfile
from pathlib import Path
from strict_json import loads
from release_verify import verify,read_bounded_file,file_signature

MAX_COLLECTION_BYTES=500_000_000


def check(manifest,expected=None,*,require_source=False):
    from cancellation import checkpoint
    checkpoint()
    if type(require_source) is not bool:raise ValueError('require_source must be bool')
    manifest=Path(manifest)
    raw=read_bounded_file(manifest,1_000_000,'Манифест слишком большой')
    digest=hashlib.sha256(raw).hexdigest()
    if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-fA-F]{64}',expected) or not hmac.compare_digest(digest,expected.lower())):raise ValueError('SHA256 манифеста не совпадает')
    data=loads(raw.decode('utf-8-sig'))
    schema=data.get('schema',1) if isinstance(data,dict) else None
    if type(schema) is not int or schema not in (1,2) or require_source and schema!=2:raise ValueError('Требуется корректная схема коллекции исходников')
    if schema==2 and set(data)!={'schema','base','latest','releases'}:raise ValueError('Некорректная схема коллекции')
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
        if schema==2:
            if set(row)!={'version','archive','sha256','bytes','source_tree_sha256','source_manifest_sha256'} or any(not isinstance(row.get(k),str) or not re.fullmatch('[0-9a-f]{64}',row[k]) for k in ('source_tree_sha256','source_manifest_sha256')):raise ValueError('Некорректные отпечатки исходников')
        total_bytes+=row['bytes']
        if total_bytes>MAX_COLLECTION_BYTES:raise ValueError('Превышен суммарный размер коллекции')
        pending.append((v,archive_name,row));previous=current
    if data.get('latest')!=rows[-1]['version']:raise ValueError('Некорректная последняя версия')
    if schema==2:
        # Preflight every physical size before opening any compressed content.
        for v,archive_name,row in pending:
            checkpoint()
            if file_signature((manifest.parent/archive_name).lstat())[2]!=row['bytes']:
                raise ValueError('Размер архива не соответствует манифесту')
    for v,archive_name,row in pending:
        checkpoint()
        result=verify(manifest.parent/archive_name,row['sha256'],source=True) if schema==2 else verify(manifest.parent/archive_name,row['sha256'])
        checkpoint()
        if result['Version']!=v or result['Bytes']!=row['bytes'] or not hmac.compare_digest(result['SHA256'],row['sha256'].lower()):raise ValueError('Архив не соответствует манифесту')
        item={'Version':v,'SHA256':result['SHA256']}
        if schema==2:
            if result.get('SourceManifestVerified') is not True or result.get('SourceTreeSHA256')!=row['source_tree_sha256'] or result.get('SourceManifestSHA256')!=row['source_manifest_sha256']:raise ValueError('Отпечатки исходников не совпадают')
            item.update(SourceTreeSHA256=result['SourceTreeSHA256'],SourceManifestSHA256=result['SourceManifestSHA256'])
        results.append(item)
    checkpoint()
    return {'Status':'OK','Schema':schema,'SourceInventoryVerified':schema==2,'TotalBytes':total_bytes,'Verified':len(results),'ManifestSHA256':digest,'ManifestHashVerified':expected is not None,'Releases':results,'Note':'Проверка структуры и хешей; подлинность требует независимо доверенного манифеста.'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('manifest',type=Path);p.add_argument('--sha256');p.add_argument('--source',action='store_true');a=p.parse_args()
    try:print(json.dumps(check(a.manifest,a.sha256,require_source=a.source),ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,RuntimeError,NotImplementedError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
