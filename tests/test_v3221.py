import stat
from pathlib import Path
from types import SimpleNamespace
import pytest
from snapshot_policy import read_manifest, source_plan, MAX_MANIFEST_BYTES, MAX_MANIFEST_ENTRIES


def test_manifest_crlf_and_utf8(tmp_path):
    (tmp_path/'test-source-files.txt').write_bytes('a.py\r\nтест.py\r\n'.encode('utf-8'))
    assert read_manifest(tmp_path) == ['a.py', 'тест.py']
    for name in ('a.py', 'тест.py', 'uv.lock'):
        (tmp_path/name).touch()
    assert [name for name, _ in source_plan(tmp_path, read_manifest(tmp_path))] == ['a.py', 'тест.py', 'uv.lock']


def test_manifest_size_budgets(tmp_path):
    p = tmp_path/'test-source-files.txt'
    for raw in (b'x'*(MAX_MANIFEST_BYTES+1), b'x\n'*(MAX_MANIFEST_ENTRIES+1), b''):
        p.write_bytes(raw)
        with pytest.raises(ValueError, match='manifest'):
            read_manifest(tmp_path)


def test_manifest_reparse_refused_before_open(tmp_path, monkeypatch):
    p = tmp_path/'test-source-files.txt'
    p.touch()
    original = Path.lstat
    def lstat(self, *args, **kwargs):
        if self == p:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, 'lstat', lstat)
    monkeypatch.setattr(Path, 'open', lambda *a, **kw: pytest.fail('manifest opened before validation'))
    with pytest.raises(ValueError, match='reparse'):
        read_manifest(tmp_path)


def test_manifest_directory_and_missing_file(tmp_path):
    p = tmp_path/'test-source-files.txt'
    with pytest.raises(ValueError, match='Missing source file'):
        read_manifest(tmp_path)
    p.mkdir()
    with pytest.raises(ValueError, match='Not a regular'):
        read_manifest(tmp_path)
    with pytest.raises(ValueError, match='Missing source file'):
        source_plan(tmp_path, ['missing.py'])


def test_manifest_rejects_unusual_line_separator(tmp_path):
    p = tmp_path/'test-source-files.txt'
    p.write_bytes(b'a.py\rb.py\n')
    with pytest.raises(ValueError, match='Unsafe source path'):
        source_plan(tmp_path, read_manifest(tmp_path))
    p.write_bytes(b'a.py\n\n')
    (tmp_path/'a.py').touch()
    with pytest.raises(ValueError, match='Unsafe source path'):
        source_plan(tmp_path, read_manifest(tmp_path))
