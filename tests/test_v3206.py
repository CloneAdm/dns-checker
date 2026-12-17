import stat
from types import SimpleNamespace
from pathlib import Path
import pytest
from snapshot_policy import safe_local, source_plan, relative_parts


def test_snapshot_rejects_portable_aliases(tmp_path):
    for name in ('./check_dns.py', 'a//b', 'a/../b', 'NUL.txt', 'com¹.py', 'aux /x', 'data./x', 'x. ', '/x', 'C:/x', 'a\\b', 'x\x00y', 'foo/..'):
        with pytest.raises(ValueError):
            relative_parts(name)
    (tmp_path/'uv.lock').write_text('lock', encoding='utf-8')
    (tmp_path/'a').mkdir()
    (tmp_path/'a'/'x.py').write_text('x', encoding='utf-8')
    for names in (['a/x.py', 'A/y.py'], ['a/x.py', 'a/x.py'], ['a/x.py', 'a'], ['a/x.py', 'uv.lock'], ['a/x.py', 'UV.LOCK']):
        with pytest.raises(ValueError):
            source_plan(tmp_path, names)
    assert [name for name, _ in source_plan(tmp_path, ['a/x.py'])] == ['a/x.py', 'uv.lock']


def test_snapshot_rejects_private_artifacts(tmp_path):
    for name in ('private.db-wal', 'private.sqlite3-shm', 'cache.pyc', 'jobs.schedule.lock', 'a/.env.production', 'a/__pycache__/x', 'a/config.local.json', 'reports/x'):
        with pytest.raises(ValueError, match='Private'):
            source_plan(tmp_path, [name])


def test_snapshot_windows_reparse_without_is_junction(tmp_path, monkeypatch):
    path = tmp_path/'linked'
    path.mkdir()
    original = Path.lstat
    def lstat(self, *args, **kwargs):
        if self == path:
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, 'lstat', lstat)
    with pytest.raises(ValueError, match='reparse'):
        safe_local(tmp_path, 'linked/child')


def test_junit_normalized_class_collision(tmp_path):
    from ci_require_tests import check
    p = tmp_path/'report.xml'
    p.write_text('<testsuite><testcase classname="tests.test_v4.LiteTests" name="test_busybox_list"><skipped/></testcase><testcase classname="test_v4.LiteTests" name="test_busybox_list"><skipped/></testcase></testsuite>', encoding='utf-8')
    with pytest.raises(ValueError, match='идентификатор'):
        check(p, [])


def test_junit_depth_bound(tmp_path):
    from ci_require_tests import check
    p = tmp_path/'report.xml'
    p.write_text('<testsuite>'*33 + '<testcase name="a"/>' + '</testsuite>'*33, encoding='utf-8')
    with pytest.raises(ValueError, match='глубокая'):
        check(p, [])
    p.write_text('<testsuites><testsuite tests="1"><testcase name="a"/></testsuite></testsuites>', encoding='utf-8')
    assert check(p, ['a']) == 1
