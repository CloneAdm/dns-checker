import io
import struct
import zipfile
import pytest
from zip_layout import archive_limits, complete_payload


class Stream(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation('non-seekable')


def sample(streamed=False):
    out = Stream() if streamed else io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('a', b'hello')
        z.writestr('b', b'world')
        z.comment = b'ordinary comment'
    return out.getvalue()


def validate(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        limits = archive_limits(raw, infos, z.start_dir, z.comment)
        for item in infos:
            n, x = struct.unpack_from('<HH', raw, item.header_offset+26)
            complete_payload(raw, item, item.header_offset+30+n+x, limits[item.header_offset])


@pytest.mark.parametrize('streamed', [False, True])
def test_zip_complete_layout(streamed):
    validate(sample(streamed))


@pytest.mark.parametrize('kind', ['prefix', 'trailer'])
def test_zip_rejects_external_bytes(kind):
    raw = sample()
    with pytest.raises(ValueError):
        validate(b'junk'+raw if kind == 'prefix' else raw+b'junk')


def test_zip_rejects_gap():
    raw = sample()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        central = z.start_dir
        comment = z.comment
    # Insert bytes before the central directory and repair its EOCD offset.
    raw = bytearray(raw[:central] + b'junk' + raw[central:])
    eocd = len(raw)-len(comment)-22
    struct.pack_into('<I', raw, eocd+16, central+4)
    with pytest.raises(ValueError, match='между'):
        validate(raw)


def test_zip_rejects_multidisk_metadata():
    raw = bytearray(sample())
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos, start, comment = z.infolist(), z.start_dir, z.comment
    struct.pack_into('<H', raw, len(raw)-len(comment)-22+4, 1)
    with pytest.raises(ValueError, match='каталога'):
        archive_limits(raw, infos, start, comment)
