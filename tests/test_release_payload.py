"""Exact physical ZIP validation; local deterministic archives only."""
import io
import random
import struct
import subprocess
import sys
import zipfile
import zlib

import pytest

from release_verify import verify
from zip_layout import verify_payload


class Stream(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation("non-seekable")


def archive(method, content, streaming=False):
    out = Stream() if streaming else io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=method) as z:
        for name, data in {
            "check_dns.py": b"VERSION = '32.0.18'\n",
            "pyproject.toml": b'version = "32.0.18"\n',
            "config.json": b"{}",
            "README.md": content,
        }.items():
            z.writestr("dns-checker/" + name, data)
    return out.getvalue()


def entry(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        item = z.getinfo("dns-checker/README.md")
        pos = z.start_dir
    while raw[pos:pos + 4] == b"PK\x01\x02":
        n, x, c = struct.unpack_from("<HHH", raw, pos + 28)
        if raw[pos + 46:pos + 46 + n] == b"dns-checker/README.md":
            return item, pos
        pos += 46 + n + x + c
    raise AssertionError("Missing central record")


def path_with_data(tmp_path, raw):
    path = tmp_path / "test.zip"
    path.write_bytes(raw)
    return path


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_hidden_expanded_bytes_cli(method, tmp_path):
    visible = b"visible\n"
    raw = bytearray(archive(method, visible + b"hidden bytes" * 10000))
    item, pos = entry(raw)
    for base, crc_off, size_off in [(item.header_offset, 14, 22), (pos, 16, 24)]:
        struct.pack_into("<I", raw, base + crc_off, zlib.crc32(visible))
        struct.pack_into("<I", raw, base + size_off, len(visible))
    # Python's public API sees only the falsely declared prefix.
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        assert z.testzip() is None
        assert z.read(item.filename) == visible
    path = path_with_data(tmp_path, raw)
    run = subprocess.run([sys.executable, "-B", "release_verify.py", str(path)],
                         capture_output=True, encoding="utf-8")
    assert run.returncode == 1
    assert '"Status": "OK"' not in run.stdout


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("streaming", [False, True])
def test_complete_valid_zip(tmp_path, method, streaming):
    content = random.Random(123).randbytes(200000) + b"x" * 200000
    path = path_with_data(tmp_path, archive(method, content, streaming))
    assert verify(path)["Status"] == "OK"


def raw_deflate(data):
    d = zlib.compressobj(wbits=-15)
    return d.compress(data) + d.flush()


@pytest.mark.parametrize("suffix", [b"trailing", raw_deflate(b"second stream")])
def test_reject_trailing_stream(suffix):
    data = b"complete"
    raw = raw_deflate(data) + suffix
    item = zipfile.ZipInfo("fixture")
    item.compress_type = zipfile.ZIP_DEFLATED
    item.compress_size = len(raw)
    item.file_size = len(data)
    item.CRC = zlib.crc32(data)
    with pytest.raises(ValueError):
        verify_payload(raw, item, 0)


def test_reject_incomplete_deflate_eof():
    data = b"complete"
    raw = raw_deflate(data)[:-1]
    item = zipfile.ZipInfo("fixture")
    item.compress_type = zipfile.ZIP_DEFLATED
    item.compress_size = len(raw)
    item.file_size = len(data)
    item.CRC = zlib.crc32(data)
    with pytest.raises(ValueError):
        verify_payload(raw, item, 0)


def test_expansion_limit_rejected_before_decode(tmp_path):
    raw = bytearray(archive(zipfile.ZIP_DEFLATED, b"short"))
    item, pos = entry(raw)
    struct.pack_into("<I", raw, item.header_offset + 22, 100000001)
    struct.pack_into("<I", raw, pos + 24, 100000001)
    with pytest.raises(ValueError):
        verify(path_with_data(tmp_path, raw))


def test_deflate_empty_and_exact_chunk_boundary(tmp_path):
    for content in (b"", b"x" * 65536, b"x" * 131072):
        assert verify(path_with_data(tmp_path, archive(zipfile.ZIP_DEFLATED, content)))["Status"] == "OK"
