"""Изолированный терминал для unit-тестов prompt_toolkit на всех ОС."""
import pytest
from prompt_toolkit.application import create_app_session
from prompt_toolkit.input import DummyInput
from prompt_toolkit.output import DummyOutput


@pytest.fixture(autouse=True)
def terminal_session():
    # pytest перехватывает stdout, а на Windows Win32Output требует console handle.
    # Это не отключает тесты рендеринга: они используют явные pipe input / output.
    with create_app_session(input=DummyInput(),output=DummyOutput()):
        yield

@pytest.fixture(autouse=True)
def private_runtime(monkeypatch,tmp_path):
    # Default-config tests must never inspect or write the operator's state.
    monkeypatch.delenv("DNS_CHECKER_PORTABLE",raising=False)
    monkeypatch.setenv("DNS_CHECKER_RUNTIME_ROOT",str(tmp_path/"runtime"))
