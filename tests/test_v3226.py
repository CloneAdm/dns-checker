import pytest
from runner_lock import exclusive_run


def test_runner_lock_excludes_concurrent_operation(tmp_path):
    path = tmp_path/'runner.lock'
    with exclusive_run(path):
        token = path.read_text(encoding='ascii')
        with pytest.raises(ValueError, match='lock exists'):
            with exclusive_run(path):
                pytest.fail('concurrent operation acquired lock')
        assert path.read_text(encoding='ascii') == token
    assert not path.exists()
    with exclusive_run(path):
        assert path.is_file()


def test_runner_lock_released_on_exception(tmp_path):
    path = tmp_path/'runner.lock'
    with pytest.raises(RuntimeError):
        with exclusive_run(path):
            raise RuntimeError('test failed')
    assert not path.exists()


def test_runner_lock_preserves_existing_and_replacement(tmp_path):
    path = tmp_path/'runner.lock'
    path.write_text('stale', encoding='ascii')
    with pytest.raises(ValueError):
        with exclusive_run(path):
            pytest.fail('stale lock ignored')
    assert path.read_text(encoding='ascii') == 'stale'
    path.unlink()
    with exclusive_run(path):
        path.write_text('replacement', encoding='ascii')
    assert path.read_text(encoding='ascii') == 'replacement'


def test_runner_lock_different_roots_independent(tmp_path):
    first = tmp_path/'first.lock'
    second = tmp_path/'second.lock'
    with exclusive_run(first), exclusive_run(second):
        assert first.is_file() and second.is_file()
    assert not first.exists() and not second.exists()
