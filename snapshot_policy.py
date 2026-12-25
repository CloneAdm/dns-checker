"""Validate a portable test-source manifest before copying any files."""
import re
import stat
import unicodedata

PRIVATE_DIRS = {'.git', '.venv', '.venv-test', '.tools', '.cache', '.test-results', 'data', 'reports', 'config.local.json', '.env', '__pycache__', '.pytest_cache', 'dist', 'build'}
PRIVATE_SUFFIXES = ('.key', '.pem', '.sqlite', '.sqlite3', '.db', '.pfx', '.p12', '.sqlite-wal', '.sqlite-shm', '.sqlite3-wal', '.sqlite3-shm', '.db-wal', '.db-shm', '.pyc', '.schedule.lock')
DEVICE = re.compile(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])')


def relative_parts(name):
    if not isinstance(name, str) or not name or '\\' in name:
        raise ValueError('Unsafe source path')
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


def source_plan(root, names):
    if not names:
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
        src = safe_local(root, name)
        info = src.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Not a regular source file: ' + name)
        plan.append((name, src))
    return plan
