"""Verify a local release evidence package; never publishes or creates tags."""
import argparse
import datetime as dt
import hashlib
import hmac
import json
from pathlib import Path
import re
import tempfile
import zipfile
import xml.etree.ElementTree as ET

from cancellation import checkpoint
from ci_skip_policy import verify as verify_policy


def verify(path,platform):
    return verify_policy(path,platform,require_critical=True)
from release_build import project_version,version_tuple
from release_verify import read_bounded_file,file_signature
from strict_json import loads

ROOT=Path(__file__).resolve().parent
PLATFORMS={'ubuntu-latest':'linux','windows-latest':'win32','macos-latest':'darwin'}
MATRIX={(os,python) for os in PLATFORMS for python in ('3.10','3.13')}
MANUAL_CHECKS={'launch','navigation','resize','exit','plain_fallback'}
PORTABLE_NAMES={f'portable / portable ({os})' for os in PLATFORMS}
BASE_FIELDS={'schema','version','commit','run_id','workflow_conclusion','jobs','manual_windows'}


def digest(value,size=64):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9a-f]{'+str(size)+r'}',value):
        raise ValueError('Некорректный хеш свидетельства')
    return value


def positive_id(value):
    if type(value) is not int or not 1<=value<=2**63-1:
        raise ValueError('Некорректный идентификатор CI')
    return value


def utc_time(value):
    if not isinstance(value,str) or len(value)>64 or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})',value):
        raise ValueError('Некорректное время ручной проверки')
    # Python 3.10 does not accept the ISO UTC designator Z.
    normalized=value[:-1]+'+00:00' if value.endswith('Z') else value
    normalized=re.sub(r'\.(\d{1,6})(?=[+-]\d{2}:\d{2}$)',lambda match:'.'+match.group(1).ljust(6,'0'),normalized)
    stamp=dt.datetime.fromisoformat(normalized)
    if stamp.tzinfo is None or stamp.utcoffset() is None:raise ValueError('Ручная проверка требует часовой пояс')
    return stamp.astimezone(dt.timezone.utc).isoformat()


def check_manual_windows(manual,expected_commit,expected_version,*,now=None):
    """Validate the claimed manual check before accessing expensive artifacts."""
    checkpoint()
    if not isinstance(manual,dict) or set(manual)!={'commit','version','checked_utc','checks'} or manual['commit']!=expected_commit or manual['version']!=expected_version:
        raise ValueError('Ручная проверка Windows не привязана к версии')
    checks=manual['checks']
    if not isinstance(checks,dict) or set(checks)!=MANUAL_CHECKS or any(value is not True for value in checks.values()):
        raise ValueError('Ручная проверка Windows не завершена')
    checked=utc_time(manual['checked_utc'])
    now=dt.datetime.now(dt.timezone.utc) if now is None else now
    if not isinstance(now,dt.datetime) or now.utcoffset() is None:raise ValueError('Требуется время проверки с часовым поясом')
    if dt.datetime.fromisoformat(checked)>now+dt.timedelta(minutes=5):raise ValueError('Ручная проверка датирована будущим')
    return checked


def artifact_pins(rows,attempt):
    from release_artifacts import MAX_ZIP
    expected={f'junit-{os}-{python}' for os,python in MATRIX}
    if not isinstance(rows,dict) or set(rows)!=expected:raise ValueError('Требуется полный набор ZIP артефактов')
    ids=set()
    for base,row in rows.items():
        checkpoint()
        if not isinstance(row,dict) or set(row)!={'Name','ArtifactID','Bytes','SHA256'}:
            raise ValueError('Некорректная схема ZIP артефакта')
        allowed={base+f'-attempt-{attempt}'}
        if attempt==1:allowed.add(base)
        if not isinstance(row['Name'],str) or row['Name'] not in allowed:
            raise ValueError('Имя ZIP не соответствует попытке')
        ident=positive_id(row['ArtifactID'])
        if ident in ids:raise ValueError('Повторный ID ZIP артефакта')
        ids.add(ident)
        if type(row['Bytes']) is not int or not 1<=row['Bytes']<=MAX_ZIP:
            raise ValueError('Некорректный размер ZIP артефакта')
        digest(row['SHA256'])
    return rows


def portable_pins(rows,attempt,artifact_ids):
    from release_artifacts import PORTABLE_OS,PORTABLE_ARCH,MAX_PORTABLE_ZIP
    if not isinstance(rows,dict) or set(rows)!=PORTABLE_OS:raise ValueError('Требуются ZIP portable для трёх ОС')
    ids=set(artifact_ids)
    for system,row in rows.items():
        checkpoint()
        if not isinstance(row,dict) or set(row)!={'Name','ArtifactID','Bytes','SHA256'}:raise ValueError('Некорректная схема portable ZIP')
        allowed={f'dns-checker-{system}-{arch}-attempt-{attempt}' for arch in PORTABLE_ARCH}
        if attempt==1:allowed|={f'dns-checker-{system}-{arch}' for arch in PORTABLE_ARCH}
        if not isinstance(row['Name'],str) or row['Name'] not in allowed:raise ValueError('Имя portable ZIP не соответствует ОС или попытке')
        ident=positive_id(row['ArtifactID'])
        if ident in ids:raise ValueError('Повторный ID артефакта')
        ids.add(ident)
        if type(row['Bytes']) is not int or not 1<=row['Bytes']<=MAX_PORTABLE_ZIP:raise ValueError('Некорректный размер portable ZIP')
        digest(row['SHA256'])
    return rows


def preflight_archive_files(directory,artifacts,portable_artifacts):
    """Reject missing, redirected, or wrong-size archives before decompression."""
    checkpoint()
    directory=Path(directory)
    seen=set()
    for row in [*artifacts.values(),*portable_artifacts.values()]:
        checkpoint()
        ident=row['ArtifactID']
        if ident in seen:raise ValueError('Повторный ID артефакта')
        seen.add(ident)
    for row in [*artifacts.values(),*portable_artifacts.values()]:
        checkpoint()
        path=directory/(row['Name']+'.zip')
        try:
            size=file_signature(path.lstat())[2]
        except (OSError,ValueError) as exc:
            raise ValueError('Недоступный или небезопасный ZIP: '+row['Name']) from exc
        if size!=row['Bytes']:
            raise ValueError('Размер ZIP не совпадает: '+row['Name'])
    checkpoint()


def audit(manifest,expected_commit,expected_hash,expected_version,*,now=None,expected_repo=None,require_artifacts=False,require_portable=False):
    checkpoint()
    expected_commit=digest(expected_commit,40);expected_hash=digest(expected_hash)
    version_tuple(expected_version)
    manifest=Path(manifest)
    raw=read_bounded_file(manifest,262144)
    observed=hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(observed,expected_hash):raise ValueError('SHA256 манифеста не совпадает')
    data=loads(raw.decode('utf-8-sig'))
    if not isinstance(data,dict) or type(data.get('schema')) is not int or data['schema'] not in (1,2,3,4):
        raise ValueError('Некорректная схема свидетельств')
    schema=data['schema']
    if type(require_artifacts) is not bool or require_artifacts and schema<3:raise ValueError('Требуются свидетельства с ZIP артефактами')
    if type(require_portable) is not bool or require_portable and schema!=4:raise ValueError('Требуются свидетельства с portable ZIP')
    fields=BASE_FIELDS if schema==1 else BASE_FIELDS|{'repository','run_attempt','portable_jobs'}
    if schema>=3:fields=fields|{'artifacts'}
    if schema==4:fields=fields|{'portable_artifacts'}
    if set(data)!=fields:
        raise ValueError('Некорректная схема свидетельств')
    repository=attempt=None;portable={}
    if schema>=2:
        repository=data['repository']
        if not isinstance(repository,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}',repository):
            raise ValueError('Некорректный репозиторий')
        attempt=positive_id(data['run_attempt'])
        portable=data['portable_jobs']
        if not isinstance(portable,dict) or set(portable)!=PORTABLE_NAMES:
            raise ValueError('Требуются три portable-задания')
        for ident in portable.values():positive_id(ident)
        if len(set(portable.values()))!=len(portable):raise ValueError('Повтор portable-задания')
    artifacts=artifact_pins(data['artifacts'],attempt) if schema>=3 else {}
    portable_artifacts=portable_pins(data['portable_artifacts'],attempt,{row['ArtifactID'] for row in artifacts.values()}) if schema==4 else {}
    if expected_repo is not None and repository!=expected_repo:
        raise ValueError('Репозиторий свидетельств не совпадает')
    if data['version']!=expected_version or data['commit']!=expected_commit:
        raise ValueError('Версия или коммит свидетельств не совпадают')
    run=positive_id(data['run_id'])
    if data['workflow_conclusion']!='success':raise ValueError('Workflow не завершился успешно')
    jobs=data['jobs']
    if not isinstance(jobs,list) or len(jobs)!=6:raise ValueError('Требуется полная матрица из шести заданий')
    planned=[];pairs=set();ids=set(portable.values())
    for row in jobs:
        checkpoint()
        if not isinstance(row,dict) or set(row)!={'os','python','job_id','conclusion','report_sha256'}:
            raise ValueError('Некорректная строка матрицы')
        if not isinstance(row['os'],str) or not isinstance(row['python'],str):
            raise ValueError('Некорректная ОС или Python')
        pair=(row['os'],row['python']);ident=positive_id(row['job_id'])
        if pair not in MATRIX or pair in pairs or ident in ids or row['conclusion']!='success':
            raise ValueError('Матрица содержит пропуск, повтор или неуспешное задание')
        pairs.add(pair);ids.add(ident)
        name=f'junit-{pair[0]}-{pair[1]}.xml'
        planned.append((pair,ident,name,digest(row['report_sha256'])))
    checked=check_manual_windows(data['manual_windows'],expected_commit,expected_version,now=now)
    preflight_archive_files(manifest.parent,artifacts,portable_artifacts)
    results=[];total_bytes=0;inventories={}
    # Validate all metadata before opening any report. Verify the same immutable
    # bytes whose hash was checked, rather than reopening the source path.
    with tempfile.TemporaryDirectory(prefix='dns-checker-evidence-') as temp:
        for pair,ident,name,expected in sorted(planned):
            checkpoint()
            if schema>=3:
                from release_artifacts import junit_bytes
                pin=artifacts[name.removesuffix('.xml')]
                xml=junit_bytes(manifest.parent/(pin['Name']+'.zip'),pin['Bytes'],pin['SHA256'])
            else:xml=read_bounded_file(manifest.parent/name,16_000_000)
            total_bytes+=len(xml)
            if not hmac.compare_digest(hashlib.sha256(xml).hexdigest(),expected):
                raise ValueError('SHA256 JUnit не совпадает: '+name)
            path=Path(temp)/name;path.write_bytes(xml)
            result=verify(path,PLATFORMS[pair[0]])
            inventory=digest(result.get('inventory_sha256'))
            if pair[0] in inventories and inventories[pair[0]]!=inventory:
                raise ValueError('Наборы тестов Python на одной ОС различаются: '+pair[0])
            inventories[pair[0]]=inventory
            results.append({'OS':pair[0],'Python':pair[1],'JobID':ident,'ReportSHA256':expected,**result})
    verified_portable={}
    if schema==4:
        from release_artifacts import portable_digest
        for system,row in sorted(portable_artifacts.items()):
            checkpoint()
            verified_portable[system]={**row,**portable_digest(manifest.parent/(row['Name']+'.zip'),row['Bytes'],row['SHA256'])}
    checkpoint()
    return {'Status':'EVIDENCE_CONSISTENT','Version':expected_version,'Commit':expected_commit,'RunID':run,'ManifestSHA256':observed,
            'Jobs':results,'TestInventories':inventories,'CrossPlatformInventoryEqual':len(set(inventories.values()))==1,'TotalJUnitBytes':total_bytes,'ManualWindowsUTC':checked,'EvidenceSchema':schema,
            'Repository':repository,'RunAttempt':attempt,'PortableJobIDs':portable,'PortableEvidence':'INCLUDED' if schema>=2 else 'NOT_INCLUDED','ArtifactZIPsVerified':schema>=3,'PortableHashesVerified':schema==4,'PortableArtifacts':verified_portable,
            'Note':'Проверена согласованность локальных свидетельств. Подлинность CI, доверие к SHA256 и реальность ручной проверки подтверждаются отдельно; теги не создаются.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('manifest',type=Path);p.add_argument('--commit',required=True);p.add_argument('--sha256',required=True)
    p.add_argument('--repo',help='Require schema 2 or newer and this repository')
    p.add_argument('--require-artifacts',action='store_true',help='Require schema 3 or newer ZIP evidence')
    p.add_argument('--require-portable',action='store_true',help='Require schema 4 with all portable archive hashes')
    a=p.parse_args()
    try:print(json.dumps(audit(a.manifest,a.commit,a.sha256,project_version(ROOT),expected_repo=a.repo,require_artifacts=a.require_artifacts,require_portable=a.require_portable),ensure_ascii=False,indent=2))
    except (OSError,ValueError,RuntimeError,ET.ParseError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
