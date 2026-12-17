"""Remove inherited execution overrides from the isolated test launcher."""

BLOCKED = {
    'VIRTUAL_ENV', 'VIRTUAL_ENV_PROMPT', '__PYVENV_LAUNCHER__',
    'UV_PROJECT_ENVIRONMENT', 'UV_PROJECT', 'UV_WORKING_DIRECTORY', 'UV_DIRECTORY',
    'UV_CONFIG_FILE', 'UV_ENV_FILE', 'UV_NO_ENV_FILE', 'UV_ACTIVE', 'UV_NO_PROJECT',
    'UV_NO_SYNC', 'UV_NO_DEV', 'UV_NO_DEFAULT_GROUPS', 'UV_GROUP', 'UV_ONLY_GROUP',
    'UV_NO_GROUP', 'UV_ONLY_DEV', 'UV_NO_INSTALL_PROJECT', 'UV_NO_INSTALL_WORKSPACE',
    'UV_NO_INSTALL_PACKAGE', 'UV_FROZEN', 'UV_LOCKED', 'UV_PYTHON', 'UV_SYSTEM_PYTHON',
    'UV_TARGET', 'UV_PREFIX', 'UV_LINK_MODE', 'PLAYWRIGHT_BROWSERS_PATH',
}


def sanitized_environment(environ):
    # Compare case-insensitively on all hosts, including Windows environment keys.
    result = {k: v for k, v in environ.items()
              if not k.upper().startswith(('DNS_CHECKER_', 'PYTHON', 'PYTEST_'))
              and k.upper() not in BLOCKED}
    result.update(PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1')
    return result
