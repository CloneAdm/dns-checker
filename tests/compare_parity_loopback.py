"""Actual CLI and authenticated local HTTP parity, synthetic reports only."""
import argparse
from contextlib import closing
import hashlib
import html
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

import httpx
from observability import Store

BASE="623496f7ced7c1e6b009cb9d19622af84387b30b"
AUTH=("checker","w"*32)
AGENT={"Authorization":"Bearer "+"a"*32}


def report(address,domain="example.invalid"):
    return {"Summary":{"Domain":domain,"Queries":1,"Successful":1,"UniqueIPs":1},
            "Queries":[{"DNS":"192.0.2.53","Type":"A","Transport":"UDP","Status":"OK",
                        "Records":{address:30},"DNS_ms":12}],"UniqueIPs":[]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",type=Path,required=True)
    p.add_argument("--sha",required=True)
    p.add_argument("--baseline",action="store_true")
    args=p.parse_args()
    root=args.source.resolve()
    assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==args.sha
    assert not subprocess.check_output(["git","-C",str(root),"status","--porcelain","--untracked-files=all"],text=True).strip()
    assert (args.sha==BASE)==args.baseline
    with tempfile.TemporaryDirectory(prefix="dns-compare-fixture-") as tmp:
        db=Path(tmp)/"fixture.sqlite3";store=Store(db)
        a=store.put(report("192.0.2.1"),"fixture","direct")
        b=store.put(report("192.0.2.2"),"fixture","vpn")
        other=store.put(report("192.0.2.3","different.invalid"),"other","default")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        env={**os.environ,"DNS_CHECKER_WEB_TOKEN":AUTH[1],
             "DNS_CHECKER_AGENT_TOKENS":json.dumps({"fixture":"a"*32}),"PYTHONDONTWRITEBYTECODE":"1"}
        env.pop("PYTHONPATH",None)
        def cli(*values):
            return subprocess.check_output([sys.executable,"-B",str(root/"check_dns.py"),*values,
                "--database",str(db)],cwd=root,env=env,text=True)
        child=subprocess.Popen([sys.executable,"-B",str(root/"check_dns.py"),"web","--database",str(db),
                "--port",str(port)],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}",trust_env=False,timeout=3) as c:
                for _ in range(100):
                    if child.poll() is not None:raise RuntimeError("fixture server exited")
                    try:
                        if c.get("/api/v1/runs").status_code==401:break
                    except httpx.TransportError:pass
                    time.sleep(.05)
                else:raise RuntimeError("fixture server start timeout")
                before=hashlib.sha256(db.read_bytes()).hexdigest()
                h=c.get("/api/v1/runs",params={"limit":30,"agent":"fixture"},auth=AUTH)
                assert h.status_code==200 and h.json()==json.loads(cli("history","--limit","30","--agent","fixture"))
                assert c.get("/metrics",auth=AUTH).text==cli("metrics")
                params={"left":a,"right":b}
                cli_compare_text=cli("compare",a,b)
                cli_compare=json.loads(cli_compare_text)
                page=c.get("/compare",params=params,auth=AUTH)
                assert page.status_code==200
                body=json.loads(html.unescape(re.search(r"<pre>(.*?)</pre>",page.text,re.S).group(1)))
                assert body==cli_compare and body["Changes"][0]["ConfirmedIPChange"] is True
                api=c.get("/api/v1/compare",params=params,auth=AUTH)
                assert api.status_code==(404 if args.baseline else 200)
                if not args.baseline:
                    assert api.json()==cli_compare
                    assert c.get("/api/v1/compare",params=params).status_code==401
                    assert c.get("/api/v1/compare",params=params,headers=AGENT).status_code==401
                    assert c.get("/api/v1/compare",params=[("left",a),("left",b),("right",b)],auth=AUTH).status_code==400
                    assert c.get("/api/v1/compare",params={"left":a,"right":str(uuid.uuid4())},auth=AUTH).status_code==404
                    assert c.get("/api/v1/compare",params={"left":a,"right":other},auth=AUTH).status_code==400
                    assert c.post("/api/v1/compare",params=params,auth=AUTH).status_code==405
                assert hashlib.sha256(db.read_bytes()).hexdigest()==before
                with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True)) as cx:
                    input_bytes=[cx.execute("SELECT length(CAST(payload AS BLOB)) FROM runs WHERE id=?",(ident,)).fetchone()[0] for ident in (a,b)]
                print(json.dumps({"input_bytes":input_bytes,"cli_compare_bytes":len(cli_compare_text.encode()),
                                  "html_compare_bytes":len(page.content),"json_compare_bytes":len(api.content) if not args.baseline else None,
                                  "history_cli_api_equal":True,"metrics_cli_api_equal":True,
                                  "compare_cli_html_equal":True,"json_compare_status":api.status_code,
                                  "comparison_no_db_change":True}))
                if not args.baseline:
                    # SQLite connection context commits but does not close.
                    # Close the synthetic corruption writer before measuring;
                    # otherwise WAL checkpoint housekeeping can change main-file
                    # bytes after a read despite no change to logical data.
                    with closing(sqlite3.connect(db)) as cx:
                        with cx:
                            cx.execute("UPDATE runs SET payload=? WHERE id=?",("not-json",b))
                    def logical_rows():
                        with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True)) as cx:
                            names=[r[0] for r in cx.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
                            return {name:cx.execute("SELECT * FROM "+'"'+name.replace('"','""')+'"'+" ORDER BY rowid").fetchall() for name in names}
                    logical_before=logical_rows()
                    corrupted=hashlib.sha256(db.read_bytes()).hexdigest()
                    for route in ("/compare","/api/v1/compare"):
                        bad=c.get(route,params=params,auth=AUTH)
                        assert bad.status_code==409 and "not-json" not in bad.text
                    assert logical_rows()==logical_before
                    assert hashlib.sha256(db.read_bytes()).hexdigest()==corrupted
                    print("PASS comparison anonymous/agent denial 401, malformed/incompatible400, missing404, corrupt409, mutation405, unchanged fixture")
        finally:
            child.terminate()
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)


if __name__=="__main__":
    main()
