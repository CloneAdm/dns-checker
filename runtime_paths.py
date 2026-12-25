"""Explicit local runtime paths. Bundled assets are never writable defaults."""
from __future__ import annotations
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import tempfile

KEY="_RuntimePaths"
PRODUCT=("ZEON","DNS-Checker")
DEFAULT_DB="data/history.sqlite3"


def within(path,root):
    return path==root or root in path.parents


def absolute(value):
    p=Path(value).expanduser()
    if not p.is_absolute():raise ValueError("Runtime path must be absolute")
    return p.resolve()


def add_args(parser, info=False):
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--portable",action="store_true",help="Явно использовать старые каталоги рядом с программой")
    mode.add_argument("--runtime-root",type=Path,help="Абсолютный отдельный каталог данных")
    if info:parser.add_argument("--runtime-info",action="store_true",help="Предпросмотр путей и старых данных без записи или сети")


@dataclass(frozen=True)
class RuntimePaths:
    source:Path
    mode:str
    config:Path
    state:Path
    data:Path
    cache:Path
    root:Path|None=None

    def managed(self,base,name):
        target=base/name
        if self.mode!="portable" and (target.resolve()!=target or within(target,self.source)):
            raise ValueError("Managed runtime path aliases another location")
        return target

    @property
    def overlay(self):return self.managed(self.config,"config.local.json")
    @property
    def schedule(self):return self.managed(self.state,"schedule.json")
    @property
    def reports(self):return self.managed(self.data,"reports")
    @property
    def history(self):return self.managed(self.state,"history.sqlite3")

    def resolve(self,value,kind):
        if not isinstance(value,str) or not value.strip():raise ValueError("Invalid runtime path")
        p=Path(value).expanduser()
        if p.is_absolute():return p  # explicit owner-selected path
        if self.mode=="portable":
            return self.source/p  # exact legacy relative semantics
        if ".." in p.parts:raise ValueError("Relative runtime path must stay in its data directory")
        if kind=="database" and p==Path(DEFAULT_DB):return self.history
        base=self.state if kind=="database" else self.data
        # Existing aliases may not redirect managed defaults to arbitrary paths.
        resolved=(base/p).resolve()
        if not within(resolved,base.resolve()) or within(resolved,self.source):
            raise ValueError("Runtime path outside its managed directory")
        return resolved

    def details(self):
        legacy={}
        for key,name in (("config","config.local.json"),("data","data"),("reports","reports")):
            path=self.source/name
            try:
                if path.is_symlink():present=True
                elif path.is_dir():
                    with os.scandir(path) as entries:present=next(entries,None) is not None
                else:present=path.exists()
            except OSError:present=True
            legacy[key]={"path":str(path),"present":present}
        current={"config":self.overlay,"database":self.history,"schedule":self.schedule,
                 "reports":self.reports,"state":self.state,"data":self.data,"cache":self.cache}
        old=any(row["present"] for row in legacy.values())
        return {"mode":self.mode,"paths":{k:str(v) for k,v in current.items()},
                "legacy":legacy,"legacy_present":old,
                "destination_present":{k:v.exists() or v.is_symlink() for k,v in current.items()},
                "migration":"manual_only_no_copy_or_delete",
                "requires_choice":self.mode=="default" and old}

    def require_choice(self):
        if self.details()["requires_choice"]:
            raise ValueError("Legacy local data detected. Use --runtime-info, then explicitly choose --portable or --runtime-root (no automatic migration).")

    def metadata(self,overlay):
        return {"mode":self.mode,"source":str(self.source),"config":str(self.config),
                "state":str(self.state),"data":str(self.data),"cache":str(self.cache),
                "root":str(self.root) if self.root else None,"save":str(overlay)}


def select(source,portable=False,root=None,*,environ=None,platform=None,home=None):
    env=os.environ if environ is None else environ
    platform=sys.platform if platform is None else platform
    home=Path.home() if home is None else Path(home)
    source=Path(source).resolve()
    if not portable and root is None:
        flag=env.get("DNS_CHECKER_PORTABLE","0")
        if flag not in ("0","1"):raise ValueError("DNS_CHECKER_PORTABLE must be 0 or 1")
        portable=flag=="1";root=env.get("DNS_CHECKER_RUNTIME_ROOT") or None
    if portable and root is not None:raise ValueError("Portable and runtime-root conflict")
    if portable:return RuntimePaths(source,"portable",source,source/"data",source,source/".cache")
    if root is not None:
        base=absolute(root);paths=[base/x for x in ("config","state","data","cache")];mode="custom"
    elif platform=="win32":
        base=absolute(env.get("LOCALAPPDATA") or home/"AppData/Local")/Path(*PRODUCT)
        paths=[base/x for x in ("config","state","data","cache")];mode="default"
    elif platform=="darwin":
        base=absolute(home/"Library/Application Support")/Path(*PRODUCT)
        paths=[base/x for x in ("config","state","data")]+[absolute(home/"Library/Caches")/Path(*PRODUCT)];mode="default"
    else:
        def xdg(key,fallback):
            value=env.get(key)
            return absolute(value) if value and Path(value).is_absolute() else absolute(home/fallback)
        paths=[xdg(key,fallback)/"zeon"/"dns-checker" for key,fallback in
               (("XDG_CONFIG_HOME",".config"),("XDG_STATE_HOME",".local/state"),
                ("XDG_DATA_HOME",".local/share"),("XDG_CACHE_HOME",".cache"))]
        mode="default"
    paths=[p.resolve() for p in paths]
    if any(within(p,source) for p in paths):
        raise ValueError("Managed runtime roots must be distinct and outside bundled source")
    return RuntimePaths(source,mode,*paths,base if mode=="custom" else None)


def from_cfg(cfg,source):
    row=cfg.get(KEY)
    if not isinstance(row,dict):
        return select(source)
    return RuntimePaths(Path(row["source"]),row["mode"],*(Path(row[k]) for k in ("config","state","data","cache")),
                        Path(row["root"]) if row["root"] else None)


def args_for(cfg):
    row=cfg.get(KEY,{})
    if row.get("mode")=="portable":return ["--portable"]
    if row.get("mode")=="custom":return ["--runtime-root",row["root"]]
    return []


def args_from_options(a):
    if getattr(a,"portable",False):return ["--portable"]
    if getattr(a,"runtime_root",None):return ["--runtime-root",str(a.runtime_root)]
    return []


def read_overlay(paths,explicit):
    return Path(explicit).expanduser().resolve() if explicit else paths.overlay


def save_target(paths,explicit):
    target=read_overlay(paths,explicit)
    if within(target,paths.source):
        # The old portable overlay is the only writable bundled-tree path.
        if paths.mode=="portable" and target==paths.overlay:return target
        return paths.overlay  # source override is read-only, save separately
    return target


def config_path(cfg,source):
    row=cfg.get(KEY)
    if not isinstance(row,dict):return from_cfg(cfg,source).overlay
    target=Path(row["save"])
    paths=from_cfg(cfg,source)
    if target.is_symlink() or (within(target.resolve(),paths.source)
            and not (paths.mode=="portable" and target==paths.overlay)):
        raise ValueError("Configuration target aliases bundled source")
    return target


def mutable_config(cfg):
    return {k:v for k,v in cfg.items() if k!=KEY}


def save_settings(cfg,source,values,remove=()):
    from strict_json import read_file
    target=config_path(cfg,source)
    target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    old=read_file(target,2_000_000) if target.exists() else {}
    if not isinstance(old,dict):raise ValueError("Local configuration must be an object")
    old.pop(KEY,None)
    old.update({k:v for k,v in values.items() if k!=KEY})
    for key in remove:old.pop(key,None)
    paths=from_cfg(cfg,source)
    specification=cfg.get(KEY,{}).get("database_spec")
    if isinstance(specification,str) and old.get("Database")==str(paths.resolve(specification,"database")):
        old["Database"]=specification
    elif old.get("Database")==str(paths.history):old["Database"]=DEFAULT_DB
    temp=None
    try:
        with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",dir=target.parent,delete=False) as out:
            temp=Path(out.name);json.dump(old,out,ensure_ascii=False,indent=2,allow_nan=False)
            out.write("\n");out.flush();os.fsync(out.fileno())
        temp.replace(target)
    finally:
        if temp is not None:temp.unlink(missing_ok=True)
    return target
