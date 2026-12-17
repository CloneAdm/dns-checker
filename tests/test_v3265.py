import zipfile
import zlib
from types import SimpleNamespace
import pytest
from zip_layout import validate_payload
from release_verify import verify


def compressed(data):
    codec=zlib.compressobj(wbits=-15)
    return codec.compress(data)+codec.flush()


def entry(raw,data,**kw):
    return SimpleNamespace(**{'compress_size':len(raw),'file_size':len(data),'CRC':zlib.crc32(data),'compress_type':zipfile.ZIP_DEFLATED,**kw})


@pytest.mark.parametrize('method',[zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED])
def test_release_payload_multichunk(tmp_path,method):
    path=tmp_path/'release.zip'
    with zipfile.ZipFile(path,'w',compression=method) as z:
        for name,content in [('check_dns.py',"VERSION = '32.0.65'"),('pyproject.toml','version = "32.0.65"'),('config.json','{}'),('README.md','x'),('payload.txt','x'*200000)]:
            z.writestr('dns-checker/'+name,content)
    assert verify(path)['Version']=='32.0.65'


@pytest.mark.parametrize('delta',[-1,1])
def test_zip_payload_rejects_inconsistent_uncompressed_size(delta):
    data=b'x'*100000
    raw=compressed(data)
    with pytest.raises(ValueError,match='размер|Размер'):
        validate_payload(raw,entry(raw,data,file_size=len(data)+delta),0)


def test_zip_payload_rejects_trailing_data():
    data=b'hello'
    raw=compressed(data)+b'extra'
    with pytest.raises(ValueError,match='Лишние'):
        validate_payload(raw,entry(raw,data),0)


def test_zip_payload_rejects_incomplete_stream():
    data=b'hello'
    raw=compressed(data)[:-1]
    with pytest.raises(ValueError,match='поток'):
        validate_payload(raw,entry(raw,data),0)


def test_zip_payload_rejects_crc_mismatch():
    data=b'hello'
    raw=compressed(data)
    with pytest.raises(ValueError,match='CRC'):
        validate_payload(raw,entry(raw,data,CRC=0),0)


def test_zip_payload_empty_deflate():
    raw=compressed(b'')
    validate_payload(raw,entry(raw,b''),0)
