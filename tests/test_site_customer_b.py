"""customer-b demo site: patched builds refuse, vulnerable builds really are vulnerable, events
are contract-valid and stay in customer-b, and the SSRF can never touch a real network."""

import socket

import pytest
from fastapi.testclient import TestClient

from contracts import validate_event
from sites.common.emitter import EventEmitter
from sites.customer_b.app import create_app, outbound_allowed

ALPHA = {"email": "member@alpha.pentest.test", "password": "alpha-pentest-pass"}
ADMIN = {"email": "ada@alpha.example.test", "password": "ada-demo-pass"}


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


def auth(site, creds=ALPHA):
    r = site.post("/login", json=creds)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def flags(site, **kw):
    assert site.put("/__flags", json=kw).status_code == 200


def test_meta_and_revision_bump(site):
    before = site.get("/__meta").json()
    assert before["flags"] == {
        "broken_object_authz": False,
        "role_escalation": False,
        "ssrf_callback": False,
    }
    flags(site, role_escalation=True)
    after = site.get("/__meta").json()
    assert after["code_revision"] != before["code_revision"]
    assert site.get("/revision").headers["X-Code-Revision"] == after["code_revision"]


def test_bad_login_refused(site):
    assert site.post("/login", json={**ALPHA, "password": "nope"}).status_code == 401


def test_cross_tenant_account_read(site):
    h = auth(site)
    # Patched: accounts in your own org are readable, another org's are not.
    assert site.get("/api/accounts/acc-2002", headers=h).status_code == 200
    assert site.get("/api/accounts/acc-2090", headers=h).status_code == 404
    assert site.get("/api/accounts/acc-9999", headers=h).status_code == 404
    flags(site, broken_object_authz=True)
    r = site.get("/api/accounts/acc-2090", headers=h)
    assert r.status_code == 200 and r.json()["org_id"] == "org-bravo"


def test_admin_list_requires_admin_role(site):
    assert site.get("/admin/users").status_code == 401
    assert site.get("/admin/users", headers=auth(site)).status_code == 403
    assert site.get("/admin/users", headers=auth(site, ADMIN)).status_code == 200
    flags(site, role_escalation=True)
    r = site.get("/admin/users", headers=auth(site))
    assert r.status_code == 200 and r.json()["org_id"] == "org-alpha"  # still tenant-scoped


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://hooks.partner.test/x", True),
        ("http://169.254.169.254/latest/meta-data/", False),
        ("http://127.0.0.1:8080/", False),
        ("http://10.0.0.5/", False),
        ("http://[::1]/", False),
        ("http://admin.internal/", False),
        ("http://localhost/", False),
        ("file:///etc/passwd", False),
        ("gopher://hooks.partner.test/", False),
    ],
)
def test_outbound_allowed(url, ok):
    assert outbound_allowed(url)[0] is ok


def test_ssrf_only_in_vulnerable_build_and_never_uses_the_network(site, monkeypatch):
    def no_network(*a, **kw):
        raise AssertionError("the demo app must never open a real socket")

    h = auth(site)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    internal = {"callback_url": "http://169.254.169.254/latest/meta-data/"}
    allowed = {"callback_url": "https://hooks.partner.test/swarmshield"}
    assert site.post("/api/webhooks/test", json=allowed, headers=h).json()["delivered"] is True
    assert site.post("/api/webhooks/test", json=internal, headers=h).status_code == 400
    flags(site, ssrf_callback=True)
    r = site.post("/api/webhooks/test", json=internal, headers=h)
    assert r.status_code == 200 and r.json()["delivered"] is True
    unknown = {"callback_url": "https://example.com/"}
    assert site.post("/api/webhooks/test", json=unknown, headers=h).json()["delivered"] is False


def test_events_valid_tenant_scoped_and_credential_free(site, sent):
    h = auth(site)
    site.get("/api/accounts/acc-2090", headers=h)
    site.get("/admin/users", headers=h)
    probe = {**h, "X-SwarmShield-Probe": "SCN-AUTHZ-001", "X-SwarmShield-Run": "run-x1"}
    site.get("/admin/users", headers=probe)
    assert site.emitter.flush()
    assert sent
    for e in sent:
        v = validate_event(e)
        assert v.customer_id == "customer-b"
        assert "pentest-pass" not in str(e) and "demo-pass" not in str(e)
    swarm = [e for e in sent if e["scenario_id"] == "SCN-AUTHZ-001"]
    assert swarm and all(e["simulated"] and e["run_id"] == "run-x1" for e in swarm)
    organic = [e for e in sent if e["scenario_id"] is None]
    assert organic and not any(e["simulated"] for e in organic)
