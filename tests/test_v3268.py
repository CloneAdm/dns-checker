import json
import threading
import zipfile
import zlib
from types import SimpleNamespace
import pytest
import release_collection as collection
import release_verify as verifier
from cancellation import scope,Cancelled
from zip_layout import validate_payload


@pytest.mark.parametrize('action',[collection.check,verifier.verify])
def test_release_cancel_before_file_open(tmp_path,action):
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):
        action(tmp_path/'missing')


def test_collection_cancel_between_archives(tmp_path,monkeypatch):
    stop=threading.Event();calls=[]
    rows=[{'version':f'32.0.{i}','archive':f'dns-checker-public-v32.0.{i}.zip','bytes':1,'sha256':'a'*64} for i in (67,68)]
    path=tmp_path/'manifest.json'
    path.write_text(json.dumps({'base':'32.0.66','latest':'32.0.68','releases':rows}),encoding='utf-8')
    def verify(*args):
        calls.append(args);stop.set()
        return {'Version':'32.0.67','Bytes':1,'SHA256':'a'*64}
    monkeypatch.setattr(collection,'verify',verify)
    with scope(stop),pytest.raises(Cancelled):collection.check(path)
    assert len(calls)==1


def test_release_payload_cancel_during_crc(monkeypatch):
    stop=threading.Event()
    raw=b'x'*200000
    entry=SimpleNamespace(compress_size=len(raw),file_size=len(raw),CRC=zlib.crc32(raw),compress_type=zipfile.ZIP_STORED)
    real=zlib.crc32
    calls=[]
    def crc(block,value=0):
        calls.append(len(block));stop.set()
        return real(block,value)
    monkeypatch.setattr(zlib,'crc32',crc)
    with scope(stop),pytest.raises(Cancelled):validate_payload(raw,entry,0)
    assert calls==[65536]
