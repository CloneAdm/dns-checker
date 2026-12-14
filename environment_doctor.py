"""Локальная диагностика окружения без вывода адресов, путей и секретов."""
import importlib.metadata as metadata
import importlib.util
import platform
import shutil
import sys


def inspect(engine, cfg=None):
    packages = {}
    for name, module, optional in [('dnspython','dns',False),('httpx','httpx',False),('psutil','psutil',False),('prompt-toolkit','prompt_toolkit',False),('rich','rich',False),('fastapi','fastapi',False),('uvicorn','uvicorn',False),('textual','textual',True),('aioquic','aioquic',True),('cryptography','cryptography',True),('pyinstaller','PyInstaller',True)]:
        present = False
        try:
            present = importlib.util.find_spec(module) is not None
            version = metadata.version(name) if present else None
        except (ImportError, ValueError, metadata.PackageNotFoundError):
            version = None
            present = module in sys.modules or present
        packages[name] = {'Installed': present, 'Version': version, 'Optional': optional}
    tools = {name: bool(shutil.which(name)) for name in ('uv','ping','traceroute','tracert','mtr','jq','curl','openssl','ip','route','powershell','pwsh','busybox')}
    missing = [name for name, p in packages.items() if not p['Installed'] and not p['Optional']]
    result = {'Version':engine.VERSION,'Python':platform.python_version(),'Platform':platform.system(),'Architecture':platform.machine(),'Frozen':bool(getattr(sys,'frozen',False)),'Packages':packages,'Tools':tools,'MissingCore':missing,'Status':'READY' if not missing else 'MISSING_CORE','LockPresent':(engine.ROOT/'uv.lock').is_file(),'Note':'Без сетевых запросов; наличие пакета не доказывает работоспособность транспорта. Doctor требует запускаемое базовое окружение.'}
    if cfg is not None:
        result['Configuration'] = {'ResolverCount':len(cfg['Resolvers']),'EnabledResolvers':sum(r.get('Enabled',True) is True for r in cfg['Resolvers']),'Group':cfg['Group'],'Type':cfg['Type'],'Transport':cfg['Transport'],'SQLiteEnabled':cfg['SQLite']}
    return result
