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
from release_gate import digest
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


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('zip',type=Path);p.add_argument('--output',required=True,type=Path)
    p.add_argument('--bytes',required=True,type=int);p.add_argument('--sha256',required=True)
    a=p.parse_args()
    try:print(json.dumps(export_junit(a.zip,a.output,a.bytes,a.sha256),ensure_ascii=False,indent=2))
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
