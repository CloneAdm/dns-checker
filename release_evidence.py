"""Assemble local release evidence from exported GitHub REST metadata and JUnit."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile
import xml.etree.ElementTree as ET

from cancellation import checkpoint
from release_build import ROOT,ensure_new,project_version,publish_file,temporary_output,version_tuple
from release_gate import MATRIX,PORTABLE_NAMES,audit,digest,positive_id,check_manual_windows,preflight_archive_files
from release_verify import read_bounded_file
from strict_json import loads

TEST_NAMES={f'tests ({os}, {python})':(os,python) for os,python in MATRIX}
EXPECTED_NAMES=set(TEST_NAMES)|PORTABLE_NAMES


def read_json(path):
    return loads(read_bounded_file(path,2_000_000).decode('utf-8-sig'))


def metadata(run,jobs,repo,commit,version):
    checkpoint()
    if not isinstance(repo,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}',repo):
        raise ValueError('Некорректный репозиторий')
    digest(commit,40);version_tuple(version)
    if not isinstance(run,dict) or not isinstance(run.get('repository'),dict) or run['repository'].get('full_name')!=repo or run.get('head_sha')!=commit or run.get('path')!='.github/workflows/ci.yml':
        raise ValueError('Метаданные workflow относятся к другому источнику')
    if run.get('head_branch') not in ('main','release/'+version) or run.get('status')!='completed' or run.get('conclusion')!='success':
        raise ValueError('Требуется завершённый успешный workflow нужной ветки')
    run_id=positive_id(run.get('id'));attempt=positive_id(run.get('run_attempt'))
    if not isinstance(jobs,dict) or type(jobs.get('total_count')) is not int or not isinstance(jobs.get('jobs'),list) or jobs['total_count']!=len(jobs['jobs']) or len(jobs['jobs'])!=len(EXPECTED_NAMES):
        raise ValueError('Неполный или неожиданный список заданий CI')
    by_name={};ids=set()
    for row in jobs['jobs']:
        checkpoint()
        if not isinstance(row,dict) or not isinstance(row.get('name'),str):raise ValueError('Некорректное задание CI')
        name=row['name'];ident=positive_id(row.get('id'))
        if name not in EXPECTED_NAMES or name in by_name or ident in ids:
            raise ValueError('Неожиданное или повторное задание CI')
        if row.get('head_sha')!=commit or type(row.get('run_id')) is not int or row['run_id']!=run_id or type(row.get('run_attempt')) is not int or row['run_attempt']!=attempt or row.get('status')!='completed' or row.get('conclusion')!='success':
            raise ValueError('Задание CI не соответствует успешной попытке workflow')
        by_name[name]=ident;ids.add(ident)
    return run_id,by_name


def assemble(run_file,jobs_file,manual_file,target,repo,commit,version,*,artifacts_file=None,portable=False):
    """All reports must be siblings of target. Exported metadata is not signed."""
    checkpoint()
    target=Path(target);ensure_new(target)
    run=read_json(run_file);jobs=read_json(jobs_file);manual=read_json(manual_file)
    run_id,by_name=metadata(run,jobs,repo,commit,version)
    if type(portable) is not bool or portable and artifacts_file is None:raise ValueError('Portable требует список артефактов')
    check_manual_windows(manual,commit,version)
    artifacts=None;portable_rows=None
    if artifacts_file is not None:
        from release_artifacts import artifact_plan,junit_bytes,portable_plan
        listing=read_json(artifacts_file)
        artifacts=artifact_plan(run,listing,repo,commit,version)
        if portable:portable_rows=portable_plan(run,listing,repo,commit,version)
        preflight_archive_files(target.parent,artifacts,portable_rows or {})
    rows=[]
    for name,(os,python) in sorted(TEST_NAMES.items()):
        checkpoint()
        if artifacts is None:report=read_bounded_file(target.parent/f'junit-{os}-{python}.xml',16_000_000)
        else:
            pin=artifacts[f'junit-{os}-{python}']
            report=junit_bytes(target.parent/(pin['Name']+'.zip'),pin['Bytes'],pin['SHA256'])
        rows.append({'os':os,'python':python,'job_id':by_name[name],'conclusion':'success','report_sha256':hashlib.sha256(report).hexdigest()})
    data={'schema':2,'version':version,'commit':commit,'run_id':run_id,'workflow_conclusion':'success','jobs':rows,'manual_windows':manual,
          'repository':repo,'run_attempt':run['run_attempt'],'portable_jobs':{name:by_name[name] for name in sorted(PORTABLE_NAMES)}}
    if artifacts is not None:data.update(schema=3,artifacts=artifacts)
    if portable_rows is not None:data.update(schema=4,portable_artifacts=portable_rows)
    raw=(json.dumps(data,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode('utf-8')
    pin=hashlib.sha256(raw).hexdigest()
    temp=temporary_output(target)
    try:
        temp.write_bytes(raw)
        if portable_rows is not None:result=audit(temp,commit,pin,version,expected_repo=repo,require_portable=True)
        elif artifacts is not None:result=audit(temp,commit,pin,version,expected_repo=repo,require_artifacts=True)
        else:result=audit(temp,commit,pin,version,expected_repo=repo)
        publish_file(temp,target)
        return {**result,'Path':str(target),'Repository':repo,'RunAttempt':run['run_attempt'],'PortableJobIDs':{name:by_name[name] for name in sorted(PORTABLE_NAMES)},
                'Note':'Локальная согласованность экспортированных данных; доверие к GitHub и реальность ручной проверки подтверждаются отдельно.'}
    finally:
        temp.unlink(missing_ok=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',required=True,type=Path);p.add_argument('--jobs',required=True,type=Path);p.add_argument('--manual',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path);p.add_argument('--repo',required=True);p.add_argument('--commit',required=True)
    p.add_argument('--artifacts',type=Path,help='GitHub REST artifact listing; original ZIPs must be siblings of output')
    p.add_argument('--portable',action='store_true',help='Require all three original portable ZIPs as well')
    a=p.parse_args()
    try:print(json.dumps(assemble(a.run,a.jobs,a.manual,a.output,a.repo,a.commit,project_version(ROOT),artifacts_file=a.artifacts,portable=a.portable),ensure_ascii=False,indent=2))
    except (OSError,ValueError,RuntimeError,ET.ParseError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
