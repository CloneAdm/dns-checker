"""Validate a portable test-source manifest before copying any files."""
import re
import stat
import unicodedata

PRIVATE_DIRS = {'.git', '.venv', '.venv-test', '.tools', '.test-results', 'data', 'reports', 'config.local.json', '.env', '__pycache__', '.pytest_cache', 'dist', 'build'}
PRIVATE_SUFFIXES = ('.key', '.pem', '.sqlite', '.sqlite3', '.db', '.pfx', '.p12', '.sqlite-wal', '.sqlite-shm', '.sqlite3-wal', '.sqlite3-shm', '.db-wal', '.db-shm', '.pyc', '.schedule.lock')
DEVICE = re.compile(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])')


MAX_PATH_BYTES = 4096
MAX_PATH_COMPONENTS = 64


def validate_path_budget(name):
    if len(name)>MAX_PATH_BYTES or len(name.encode('utf-8'))>MAX_PATH_BYTES:
        raise ValueError('Path exceeds byte budget')
    if name.count('/')+1>MAX_PATH_COMPONENTS:
        raise ValueError('Path exceeds component budget')


def relative_parts(name):
    if not isinstance(name, str) or not name or '\\' in name:
        raise ValueError('Unsafe source path')
    validate_path_budget(name)
    parts = name.split('/')
    for part in parts:
        if (not part or part in ('.', '..') or part.rstrip(' .') != part
                or not part.isprintable() or any(c in '<>:"|?*' for c in part)
                or DEVICE.fullmatch(part.split('.')[0].rstrip(' '))
                or len(part.encode('utf-8')) > 255 or len(part.encode('utf-16-le')) // 2 > 255):
            raise ValueError('Unsafe source path: ' + name)
    return parts


def safe_local(root, relative):
    path = root
    for part in relative_parts(relative):
        path = path / part
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        # Python 3.10 has no Path.is_junction; lstat exposes Windows reparse flags.
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError('Symlink/reparse point refused: ' + str(path))
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('Path escaped root')
    return path


MAX_MANIFEST_BYTES = 262144
MAX_MANIFEST_ENTRIES = 4096


def regular_source(root, name):
    try:
        path = safe_local(root, name)
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError('Missing source file: ' + name) from exc
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('Not a regular source file: ' + name)
    return path


def read_manifest(root):
    path = regular_source(root, 'test-source-files.txt')
    with path.open('rb') as handle:
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError('Source manifest exceeds byte budget')
    names = raw.decode('utf-8').replace('\r\n', '\n').split('\n')
    if names[-1] == '':
        names.pop()
    if not names or len(names) > MAX_MANIFEST_ENTRIES:
        raise ValueError('Invalid source manifest size')
    return names


def source_plan(root, names):
    if not names or len(names) > MAX_MANIFEST_ENTRIES:
        raise ValueError('Invalid source manifest')
    plan = []
    spellings = {}
    files = set()
    directories = set()
    for name in [*names, 'uv.lock']:
        parts = relative_parts(name)
        if any(p.casefold() in PRIVATE_DIRS or p.casefold().startswith('.env.') or p.casefold().endswith(PRIVATE_SUFFIXES) for p in parts):
            raise ValueError('Private path in source manifest')
        if name != 'uv.lock' and parts[0].casefold() == 'uv.lock':
            raise ValueError('Lock must be copied separately')
        keys = []
        for i in range(1, len(parts) + 1):
            spelling = '/'.join(parts[:i])
            key = unicodedata.normalize('NFC', spelling).casefold()
            if key in spellings and spellings[key] != spelling:
                raise ValueError('Aliased source path')
            spellings[key] = spelling
            keys.append(key)
        if keys[-1] in files or keys[-1] in directories or any(k in files for k in keys[:-1]):
            raise ValueError('Duplicate or conflicting source path')
        files.add(keys[-1])
        directories.update(keys[:-1])
        src = regular_source(root, name)
        plan.append((name, src))
    return plan
