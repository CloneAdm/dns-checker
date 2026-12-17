import hashlib
import struct
import threading
import zipfile
import pytest
from anchor_update import review
from cancellation import scope,Cancelled


def bundle(tmp_path,method=zipfile.ZIP_DEFLATED):
    path=tmp_path/'anchors.zip'
    with zipfile.ZipFile(path,'w',compression=method) as z:
        z.writestr('root-anchors.xml',b'xml')
        z.writestr('root-anchors.p7s',b'sig')
    return path


@pytest.mark.parametrize('method',[zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED])
def test_anchor_review_checks_exact_valid_bundle(tmp_path,monkeypatch,method):
    import root_anchors
    path=bundle(tmp_path,method)
    def cms(xml,sig,*args):
        assert xml.read_bytes()==b'xml' and sig.read_bytes()==b'sig'
        return ['test-ds']
    monkeypatch.setattr(root_anchors,'load_cms',cms)
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    result=review(path,'ca','a'*64,digest)
    assert result['Status']=='VERIFIED' and result['SHA256']==digest
    assert result['DS']==['test-ds']


@pytest.mark.parametrize('where',['before','after'])
def test_anchor_review_rejects_non_zip_bytes_before_cms(tmp_path,monkeypatch,where):
    import root_anchors
    path=bundle(tmp_path)
    raw=path.read_bytes()
    path.write_bytes(b'extra'+raw if where=='before' else raw+b'extra')
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('CMS must not run'))
    with pytest.raises(ValueError):review(path,'ca','a'*64)


def test_anchor_review_rejects_corrupt_payload_before_cms(tmp_path,monkeypatch):
    import root_anchors
    path=bundle(tmp_path,zipfile.ZIP_STORED)
    raw=bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as z:
        entry=z.getinfo('root-anchors.xml')
        offset=entry.header_offset
    name,extra=struct.unpack_from('<HH',raw,offset+26)
    raw[offset+30+name+extra]^=1
    path.write_bytes(raw)
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('CMS must not run'))
    with pytest.raises(ValueError,match='CRC'):review(path,'ca','a'*64)


def test_anchor_review_cancellation_after_payload_validation(tmp_path,monkeypatch):
    import root_anchors,zip_layout
    path=bundle(tmp_path)
    stop=threading.Event()
    real=zip_layout.validate_payload
    def validate(*args):
        real(*args)
        stop.set()
    monkeypatch.setattr(zip_layout,'validate_payload',validate)
    monkeypatch.setattr(root_anchors,'load_cms',lambda *a:pytest.fail('CMS must not run'))
    with scope(stop),pytest.raises(Cancelled):review(path,'ca','a'*64)
