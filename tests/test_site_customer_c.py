"""customer-c demo site: patched builds hold, vulnerable builds really are vulnerable, the
database stays read-only, uploads never touch the real disk, and events stay in customer-c."""

import builtins

import pytest
from fastapi.testclient import TestClient

from contracts import validate_event
from sites.common.emitter import EventEmitter
from sites.customer_c.app import create_app, safe_upload_path

EDITOR = {"email": "editor@cms.pentest.test", "password": "cms-pentest-pass"}


@pytest.fixture
def sent():
    return []


@pytest.fixture
def site(sent, tmp_path):
    def send(batch):
        sent.extend(batch)
        return {"accepted": [e["event_id"] for e in batch], "rejected": []}

    emitter = EventEmitter(send, tmp_path / "fallback.jsonl")
    with TestClient(create_app(emitter=emitter)) as client:
        client.emitter = emitter
        yield client


def auth(site):
    r = site.post("/login", json=EDITOR)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def flags(site, **kw):
    assert site.put("/__flags", json=kw).status_code == 200


def titles(r):
    return [x["title"] for x in r.json()["results"]]


def test_search_returns_published_only(site):
    assert titles(site.get("/search", params={"q": "Compost"})) == ["Composting basics"]
    assert site.get("/search", params={"q": "Draft"}).json()["results"] == []


def test_search_injection_only_in_vulnerable_build(site):
    payload = {"q": "zz%' OR '1'='1' --"}
    assert site.get("/search", params=payload).json()["results"] == []  # literal text
    assert site.get("/search", params={"q": "it's"}).status_code == 200
    flags(site, unsafe_input_handling=True)
    leaked = titles(site.get("/search", params=payload))
    assert any(t.startswith("Draft:") for t in leaked)  # drafts leak through the injection
    assert site.get("/search", params={"q": "it's"}).status_code == 500


def test_database_is_read_only_and_refuses_stacked_statements(site):
    flags(site, unsafe_input_handling=True)
    for q in ["x'; DELETE FROM articles; --", "x' UNION SELECT 1, 2 --"]:
        site.get("/search", params={"q": q})
    # Stacked writes are refused (sqlite3 runs one statement; the DB is query_only).
    flags(site, unsafe_input_handling=False)
    assert len(site.get("/search", params={"q": ""}).json()["results"]) == 3


def test_preview_encodes_unless_vulnerable(site):
    tag = '<b data-x="1">hi</b>'
    assert "&lt;b" in site.post("/comments/preview", json={"text": tag}).text
    assert "&lt;b" in site.get("/comments/preview", params={"text": tag}).text
    flags(site, missing_output_encoding=True)
    assert tag in site.post("/comments/preview", json={"text": tag}).text


@pytest.mark.parametrize(
    "name,ok",
    [
        ("report.txt", True),
        ("../public/x.txt", True),  # kept, but reduced to a base name inside uploads/
        ("..\\..\\x.txt", True),
        ("/etc/passwd", True),
        ("..", False),
        ("", False),
    ],
)
def test_safe_upload_path(name, ok):
    path = safe_upload_path(name)
    assert (path is not None) is ok
    if path:
        assert path.startswith("uploads/") and ".." not in path


def test_upload_traversal_only_in_vulnerable_build(site, monkeypatch):
    real_open = builtins.open

    def no_disk_writes(file, mode="r", *a, **kw):
        if any(m in mode for m in "wax+"):
            raise AssertionError(f"the demo app must not write to disk ({file})")
        return real_open(file, mode, *a, **kw)

    h = auth(site)
    monkeypatch.setattr(builtins, "open", no_disk_writes)
    evil = {"filename": "../public/pwn.txt", "content": "hello"}
    assert site.post("/uploads", json=evil).status_code == 401  # login required
    r = site.post("/uploads", json=evil, headers=h)
    assert r.status_code == 201 and r.json()["stored_at"].startswith("uploads/")
    assert site.get("/public/pwn.txt").status_code == 404
    flags(site, insecure_upload_path=True)
    r = site.post("/uploads", json=evil, headers=h)
    assert r.json()["stored_at"] == "public/pwn.txt"
    assert site.get("/public/pwn.txt").text == "hello"


def test_events_valid_and_tenant_scoped(site, sent):
    h = auth(site)
    site.get("/search", params={"q": "tomato"})
    probe = {**h, "X-SwarmShield-Probe": "SCN-UPLOAD-001", "X-SwarmShield-Run": "run-c1"}
    site.post("/uploads", json={"filename": "a.txt", "content": "x"}, headers=probe)
    assert site.emitter.flush()
    assert sent
    for e in sent:
        assert validate_event(e).customer_id == "customer-c"
        assert "pentest-pass" not in str(e)
    swarm = [e for e in sent if e["scenario_id"] == "SCN-UPLOAD-001"]
    assert swarm and all(e["simulated"] and e["run_id"] == "run-c1" for e in swarm)
