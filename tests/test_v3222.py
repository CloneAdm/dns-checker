import pytest
from runner_env import sanitized_environment


@pytest.mark.parametrize('name', ['pytest_addopts', 'PYTEST_PLUGINS', 'PYTHONINSPECT', 'PythonPath', 'PYTHONPYCACHEPREFIX', 'PYTHONUSERBASE', 'DNS_CHECKER_AGENT_TOKEN', 'UV_PROJECT', 'UV_WORKING_DIRECTORY', 'UV_ENV_FILE', 'UV_CONFIG_FILE', 'UV_NO_DEV', 'UV_NO_DEFAULT_GROUPS', 'UV_FROZEN', 'UV_ACTIVE', 'UV_PYTHON', '__PYVENV_LAUNCHER__', 'playwright_browsers_path'])
def test_test_environment_removes_execution_overrides(name):
    assert name not in sanitized_environment({name:'production'})


def test_test_environment_preserves_network_and_tool_settings():
    env = {'PATH':'tools', 'UV_INDEX_URL':'https://index.example', 'UV_NATIVE_TLS':'true', 'SSL_CERT_FILE':'ca.pem', 'HTTPS_PROXY':'http://proxy.example', 'UV_CACHE_DIR':'cache', 'HOME':'home'}
    clean = sanitized_environment(env)
    assert all(clean[k] == v for k,v in env.items())
    assert clean['PYTHONDONTWRITEBYTECODE'] == clean['PYTHONNOUSERSITE'] == '1'
    assert 'PYTHONNOUSERSITE' not in env


def test_test_environment_replaces_unsafe_python_defaults():
    env = {'PYTHONDONTWRITEBYTECODE':'0', 'PYTHONNOUSERSITE':'0', 'pythonwarnings':'ignore'}
    assert sanitized_environment(env) == {'PYTHONDONTWRITEBYTECODE':'1', 'PYTHONNOUSERSITE':'1'}
