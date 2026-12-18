import io
import struct
import zipfile
import pytest
from zip_layout import archive_limits


def archive():
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w') as z:
        z.writestr('a',b'hello')
        z.writestr('b',b'world')
        z.comment=b'comment'
    raw=out.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        return bytearray(raw),z.infolist(),z.start_dir,z.comment


def test_central_directory_valid_records():
    raw,infos,start,comment=archive()
    assert len(archive_limits(raw,infos,start,comment))==2


@pytest.mark.parametrize('field,value,fmt',[(34,1,'<H'),(42,1,'<I'),(28,65535,'<H'),(30,65535,'<H'),(32,65535,'<H')])
def test_central_directory_rejects_inconsistent_entry(field,value,fmt):
    raw,infos,start,comment=archive()
    struct.pack_into(fmt,raw,start+field,value)
    with pytest.raises(ValueError,match='центрального каталога'):
        archive_limits(raw,infos,start,comment)


def test_central_directory_rejects_invalid_signature():
    raw,infos,start,comment=archive()
    raw[start]=0
    with pytest.raises(ValueError,match='центрального каталога'):
        archive_limits(raw,infos,start,comment)
