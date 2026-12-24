"""Read-only stored comparison parity across CLI and authenticated HTTP."""
import html
import json
import re
import sqlite3
import uuid

import pytest
from fastapi.testclient import TestClient

import check_dns
import observability
from observability import Store
from web_dashboard import create_app
from test_v6 import report

AUTH=("checker","w"*32)
AGENT={"Authorization":"Bearer "+"a"*32}


@pytest.fixture
def history(tmp_path):
    path=tmp_path/"fixture.sqlite3"
    store=Store(path)
    left=store.put(report("192.0.2.1"),"fixture","direct")
    right=store.put(report("192.0.2.2"),"fixture","vpn")
    with TestClient(create_app(path,AUTH[1],{"fixture":"a"*32})) as client:
        yield path,store,client,left,right


def html_result(response):
    return json.loads(html.unescape(re.search(r"<pre>(.*?)</pre>",response.text,re.S).group(1)))


def test_exact_cli_html_json_and_unchanged_db(history,capsys):
    path,store,client,left,right=history
    before=path.read_bytes()
    params={"left":left,"right":right}
    assert check_dns.main(["compare",left,right,"--database",str(path)])==0
    cli=json.loads(capsys.readouterr().out)
    api=client.get("/api/v1/compare",params=params,auth=AUTH)
    page=client.get("/compare",params=params,auth=AUTH)
    assert api.status_code==page.status_code==200
    assert api.headers["cache-control"]=="no-store"
    assert api.json()==html_result(page)==cli
    assert api.json()["Changes"][0]["ConfirmedIPChange"] is True
    assert path.read_bytes()==before


def test_comparison_requires_reader_not_agent(history):
    _,_,client,left,right=history
    params={"left":left,"right":right}
    for route in ("/compare","/api/v1/compare"):
        assert client.get(route,params=params).status_code==401
        assert client.get(route,params=params,headers=AGENT).status_code==401
        assert client.get(route,params=params,auth=("checker","wrong")).status_code==401
        assert client.get(route).status_code==401
        assert client.post(route,params=params,auth=AUTH).status_code==405


def test_exact_query_missing_and_duplicate_rejected(history):
    _,_,client,left,right=history
    for route in ("/compare","/api/v1/compare"):
        for params in ({}, {"left":left},{"left":"x"*1000,"right":right},
                       [("left",left),("left",right),("right",right)],
                       {"left":left,"right":right,"probe":"anything"}):
            assert client.get(route,params=params,auth=AUTH).status_code==400
        missing=client.get(route,params={"left":left,"right":str(uuid.uuid4())},auth=AUTH)
        assert missing.status_code==404


def test_incompatible_and_corrupt_report_errors_identical(history):
    path,store,client,left,right=history
    unrelated=report();unrelated["Summary"]["Domain"]="different.invalid"
    other=store.put(unrelated)
    ambiguous=report();ambiguous["Queries"].append(dict(ambiguous["Queries"][0]))
    duplicate=store.put(ambiguous)
    for route in ("/compare","/api/v1/compare"):
        assert client.get(route,params={"left":left,"right":other},auth=AUTH).status_code==400
        assert client.get(route,params={"left":left,"right":duplicate},auth=AUTH).status_code==400
    with sqlite3.connect(path) as cx:
        cx.execute("UPDATE runs SET payload=? WHERE id=?",("not-json",right))
    for route in ("/compare","/api/v1/compare"):
        result=client.get(route,params={"left":left,"right":right},auth=AUTH)
        assert result.status_code==409
        assert "not-json" not in result.text


def test_comparison_bound_and_input_bound(history,monkeypatch):
    path,store,client,left,right=history
    params={"left":left,"right":right}
    monkeypatch.setattr(observability,"MAX_COMPARISON",64)
    for route in ("/compare","/api/v1/compare"):
        assert client.get(route,params=params,auth=AUTH).status_code==409
    monkeypatch.setattr(observability,"MAX_COMPARISON",8_000_000)
    monkeypatch.setattr(observability,"MAX_REPORT",64)
    for route in ("/compare","/api/v1/compare"):
        assert client.get(route,params=params,auth=AUTH).status_code==409


def test_same_id_no_new_probe(history):
    path,store,client,left,_=history
    before=path.read_bytes()
    r=client.get("/api/v1/compare",params={"left":left,"right":left},auth=AUTH)
    assert r.status_code==200
    assert r.json()["Changes"]==[] and r.json()["Common"]==1
    assert path.read_bytes()==before
