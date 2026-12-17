import io
import struct
import zipfile
from types import SimpleNamespace
import pytest
from zip_layout import entry_limits, payload_end


class Stream(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation('non-seekable')


def streamed():
    out = Stream()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('a', b'test data')
        z.writestr('b', b'second entry')
    raw = out.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        limits = entry_limits(infos, z.start_dir, len(raw))
    item = infos[0]
    n, x = struct.unpack_from('<HH', raw, item.header_offset + 26)
    return raw, item, item.header_offset + 30 + n + x, limits[item.header_offset]


def test_zip_descriptor_streamed():
    raw, item, start, limit = streamed()
    assert item.flag_bits & 8
    assert payload_end(raw, item, start, limit) == limit
    corrupted = bytearray(raw)
    corrupted[start + item.compress_size + 4] ^= 1
    with pytest.raises(ValueError, match='descriptor'):
        payload_end(corrupted, item, start, limit)


def test_zip_descriptor_unsigned():
    raw, item, start, limit = streamed()
    end = start + item.compress_size
    unsigned = raw[:end] + raw[end+4:]
    assert payload_end(unsigned, item, start, limit-4) == limit-4
    with pytest.raises(ValueError, match='descriptor'):
        payload_end(unsigned, item, start, limit-5)


def test_zip_payload_overlap_and_duplicate_offsets():
    raw, item, start, limit = streamed()
    with pytest.raises(ValueError, match='Перекрытие'):
        payload_end(raw, item, start, start+item.compress_size-1)
    with pytest.raises(ValueError, match='границы'):
        entry_limits([item, item], limit, len(raw))
    with pytest.raises(ValueError, match='границы'):
        entry_limits([SimpleNamespace(header_offset=limit)], limit, len(raw))


def test_zip_payload_without_descriptor():
    item = SimpleNamespace(compress_size=3, flag_bits=0)
    assert payload_end(b'headerabc', item, 6, 9) == 9
    with pytest.raises(ValueError, match='Перекрытие'):
        payload_end(b'headerabc', item, 6, 8)
