"""Импорт локального XML IANA, только с независимо доверенной SHA256."""
import datetime as dt
import hashlib
import hmac
import re
import xml.etree.ElementTree as ET
from pathlib import Path
import dns.rdata


def load(path,sha256,now=None):
    if not isinstance(sha256,str) or not re.fullmatch('[0-9a-fA-F]{64}',sha256):raise ValueError('Нужна доверенная SHA256 XML')
    with Path(path).open('rb') as handle:raw=handle.read(65537)
    if len(raw)>65536 or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),sha256.lower()):raise ValueError('Размер или SHA256 XML не совпадает')
    text=raw.decode('utf-8-sig')
    if '<!' in text:raise ValueError('DTD и объявления запрещены')
    try:root=ET.fromstring(text)
    except ET.ParseError as exc:raise ValueError('Некорректный XML') from exc
    if root.tag!='TrustAnchor' or root.findall('Zone')==[] or len(root.findall('Zone'))!=1 or root.findtext('Zone')!='.':raise ValueError('Требуется XML корневой зоны')
    if (root.text or '').strip():raise ValueError('Неоднозначное содержимое TrustAnchor')
    zone=root.find('Zone')
    if len(zone) or zone.attrib or (zone.tail or '').strip():raise ValueError('Неоднозначный элемент Zone')
    now=now or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:raise ValueError('Нужен часовой пояс')
    def date(value):
        parsed=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
        if parsed.tzinfo is None or parsed.utcoffset() is None:raise ValueError('Дата без часового пояса')
        return parsed
    if any(child.tag not in ('Zone','KeyDigest') for child in root):raise ValueError('Неизвестный элемент TrustAnchor')
    anchors=[];entries=root.findall('KeyDigest')
    if not 1<=len(entries)<=32:raise ValueError('Некорректное число KeyDigest')
    for item in entries:
        start=date(item.get('validFrom',''));end=date(item.get('validUntil')) if 'validUntil' in item.attrib else None
        if end is not None and end<=start:raise ValueError('Некорректное окно доверия')
        if (item.text or '').strip() or (item.tail or '').strip() or any((child.tail or '').strip() for child in item):raise ValueError('Неоднозначное содержимое KeyDigest')
        fields=[]
        for key in ('KeyTag','Algorithm','DigestType','Digest'):
            values=item.findall(key)
            if len(values)!=1 or len(values[0]) or values[0].attrib or not values[0].text:raise ValueError('Неоднозначный KeyDigest')
            fields.append(values[0].text.strip())
        if any(not re.fullmatch(r'[0-9]{1,5}',v) for v in fields[:3]) or not re.fullmatch(r'[0-9a-fA-F]+',fields[3]):raise ValueError('Некорректные поля KeyDigest')
        try:ds=dns.rdata.from_text('IN','DS',' '.join(fields))
        except dns.exception.DNSException as exc:raise ValueError('Некорректный DS') from exc
        if start<=now and (end is None or now<end) and ds.digest_type in (2,4) and ds.to_text() not in anchors:anchors.append(ds.to_text())
    if not 1<=len(anchors)<=8:raise ValueError('Нет подходящих действующих DS или их слишком много')
    return anchors


def load_cms(path,signature,ca_file,ca_sha256,now=None):
    """Проверяем detached CMS DER в OpenSSL с явно закреплённым CA-файлом.

    Системные CA не используются. Оператор независимо выбирает CA для IANA.
    Никакого сетевого получения, замены существующих anchors или автодоверия.
    """
    import shutil,subprocess,tempfile
    from cancellation import checkpoint
    checkpoint()
    if not isinstance(ca_sha256,str) or not re.fullmatch('[0-9a-fA-F]{64}',ca_sha256):raise ValueError('Нужна доверенная SHA256 CA-файла')
    def read_limited(file,limit):
        with Path(file).open('rb') as f:data=f.read(limit+1)
        if not data or len(data)>limit:raise ValueError('Некорректный размер файла CMS')
        return data
    raw=read_limited(path,65536);sig=read_limited(signature,262144);ca=read_limited(ca_file,262144)
    if not hmac.compare_digest(hashlib.sha256(ca).hexdigest(),ca_sha256.lower()):raise ValueError('SHA256 CA не совпадает')
    exe=shutil.which('openssl')
    if not exe:raise ValueError('Для CMS необходим OpenSSL 3.x')
    try:version=subprocess.run([exe,'version'],capture_output=True,timeout=5)
    except (OSError,subprocess.TimeoutExpired) as exc:raise ValueError('Не удалось проверить версию OpenSSL 3.x для CMS') from exc
    checkpoint()
    if version.returncode or not version.stdout.startswith(b'OpenSSL 3.'):raise ValueError('Для CMS необходим OpenSSL 3.x')
    # Используем проверенные копии, не повторно открываем исходные файлы после проверки хеша.
    with tempfile.TemporaryDirectory(prefix='dns-checker-cms-') as directory:
        d=Path(directory);xml=d/'anchors.xml';xml.write_bytes(raw);(d/'sig.der').write_bytes(sig);(d/'ca.pem').write_bytes(ca)
        args=[exe,'cms','-verify','-binary','-inform','DER','-in',str(d/'sig.der'),'-content',str(xml),'-CAfile',str(d/'ca.pem'),'-no-CApath','-no-CAstore','-out',str(d/'verified.xml')]
        checkpoint()
        try:proc=subprocess.run(args,capture_output=True,timeout=15)
        except (OSError,subprocess.TimeoutExpired) as exc:raise ValueError('Не удалось проверить CMS') from exc
        checkpoint()
        verified=d/'verified.xml'
        if proc.returncode or not verified.is_file():raise ValueError('CMS не подтверждена закреплённым CA')
        with verified.open('rb') as handle:output=handle.read(len(raw)+1)
        if output!=raw:raise ValueError('CMS не подтверждена закреплённым CA')
        return load(xml,hashlib.sha256(raw).hexdigest(),now)
