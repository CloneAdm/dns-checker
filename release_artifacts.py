"""Verify downloaded GitHub JUnit artifact ZIPs without extracting arbitrary paths."""
import argparse
import hashlib
import hmac
import io
import json
from pathlib import Path
import stat
import zipfile

from cancellation import checkpoint
from release_build import ensure_new,publish_file,temporary_output
from release_gate import MATRIX,digest,positive_id
from release_build import version_tuple
from release_verify import read_bounded_file,check_layout,check_member

MAX_ZIP=16_100_000
MAX_XML=16_000_000


def junit_bytes(path,expected_size,expected_sha256):
    checkpoint()
    digest(expected_sha256)
    if type(expected_size) is not int or not 1<=expected_size<=MAX_ZIP:
        raise ValueError('Некорректный размер JUnit-артефакта')
    raw=read_bounded_file(path,expected_size,'Превышен размер JUnit-артефакта')
    if len(raw)!=expected_size or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_sha256):
        raise ValueError('Размер или SHA256 JUnit-артефакта не совпадает')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist()
        if len(infos)!=1:raise ValueError('JUnit-артефакт должен содержать только results.xml')
        item=infos[0]
        if item.filename!='results.xml' or item.orig_filename!=item.filename or item.is_dir() or stat.S_IFMT(item.external_attr>>16) not in (0,stat.S_IFREG) or item.external_attr&0x410:
            raise ValueError('Недопустимый элемент JUnit-артефакта')
        if item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) or not 1<=item.file_size<=MAX_XML:
            raise ValueError('Недопустимый формат или размер JUnit XML')
        bounds=check_layout(raw,archive,infos)
        observed=check_member(raw,item,*bounds[item.header_offset])
        xml=archive.read(item)
        if not hmac.compare_digest(hashlib.sha256(xml).hexdigest(),observed):
            raise ValueError('Несогласованные данные JUnit XML')
    checkpoint()
    return xml


def export_junit(path,target,expected_size,expected_sha256):
    checkpoint()
    target=Path(target);ensure_new(target)
    xml=junit_bytes(path,expected_size,expected_sha256)
    temp=temporary_output(target)
    try:
        temp.write_bytes(xml)
        publish_file(temp,target)
        return {'Path':str(target),'ArtifactSHA256':expected_sha256,'ReportSHA256':hashlib.sha256(xml).hexdigest(),'ReportBytes':len(xml),
                'Note':'Проверка по предоставленному хешу; доверие к метаданным подтверждается отдельно.'}
    finally:temp.unlink(missing_ok=True)


def artifact_plan(run,listing,repo,commit,version):
    """Bind six JUnit archives to a successful run and its named attempt."""
    checkpoint()
    digest(commit,40);version_tuple(version)
    if not isinstance(run,dict) or not isinstance(run.get('repository'),dict) or run['repository'].get('full_name')!=repo or run.get('head_sha')!=commit or run.get('path')!='.github/workflows/ci.yml' or run.get('head_branch') not in ('main','release/'+version) or run.get('status')!='completed' or run.get('conclusion')!='success':
        raise ValueError('Метаданные запуска не соответствуют кандидату')
    run_id=positive_id(run.get('id'));attempt=positive_id(run.get('run_attempt'));repository_id=positive_id(run['repository'].get('id'))
    if not isinstance(listing,dict) or type(listing.get('total_count')) is not int or not isinstance(listing.get('artifacts'),list) or listing['total_count']!=len(listing['artifacts']) or not 6<=len(listing['artifacts'])<=100:
        raise ValueError('Неполный список артефактов')
    expected={f'junit-{os}-{python}' for os,python in MATRIX}
    names={name+f'-attempt-{attempt}':name for name in expected}
    if attempt==1:names.update({name:name for name in expected})
    rows={};ids=set()
    for item in listing['artifacts']:
        checkpoint()
        if not isinstance(item,dict) or not isinstance(item.get('name'),str):raise ValueError('Некорректный артефакт')
        name=item['name']
        if name not in names:continue
        base=names[name];ident=positive_id(item.get('id'))
        if base in rows or ident in ids or item.get('expired') is not False:raise ValueError('Повторный или просроченный артефакт')
        source=item.get('workflow_run')
        if not isinstance(source,dict) or type(source.get('id')) is not int or source['id']!=run_id or type(source.get('repository_id')) is not int or source['repository_id']!=repository_id or type(source.get('head_repository_id')) is not int or source['head_repository_id']!=repository_id or source.get('head_sha')!=commit or source.get('head_branch')!=run['head_branch']:
            raise ValueError('Артефакт относится к другому запуску или репозиторию')
        pin=item.get('digest');size=item.get('size_in_bytes')
        if not isinstance(pin,str) or not pin.startswith('sha256:') or type(size) is not int or not 1<=size<=MAX_ZIP:
            raise ValueError('Некорректный размер или SHA256 артефакта')
        rows[base]={'Name':name,'ArtifactID':ident,'Bytes':size,'SHA256':digest(pin[7:])};ids.add(ident)
    if set(rows)!=expected:raise ValueError('Требуются все шесть JUnit-артефактов нужной попытки')
    return {base:rows[base] for base in sorted(rows)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('zip',type=Path);p.add_argument('--output',required=True,type=Path)
    p.add_argument('--bytes',required=True,type=int);p.add_argument('--sha256',required=True)
    a=p.parse_args()
    try:print(json.dumps(export_junit(a.zip,a.output,a.bytes,a.sha256),ensure_ascii=False,indent=2))
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
