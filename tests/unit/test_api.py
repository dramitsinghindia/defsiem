import asyncio
import io

import pytest
from fastapi.testclient import TestClient

from defsiem.airgap import create_bundle, keygen
from defsiem.server.api import create_app
from defsiem.server.core import DefSIEMServer

ADMIN_PW = "Adm1n-Passw0rd!"

def _queue(maxsize):
    """asyncio.Queue for tests that drive the API outside a running loop.

    Python 3.9 binds a queue to the current event loop at construction, and
    get_event_loop() fails once an earlier test's asyncio.run() cleared it.
    """
    asyncio.set_event_loop(asyncio.new_event_loop())
    return asyncio.Queue(maxsize=maxsize)



@pytest.fixture
def env(server_cfg, tmp_path, monkeypatch):
    keygen(str(tmp_path / "bk.pem"), str(tmp_path / "bk.pub"))
    monkeypatch.setenv("DEFSIEM_ADMIN_PASSWORD", ADMIN_PW)
    srv = DefSIEMServer(server_cfg(bundles={"trust_keys": [str(tmp_path / "bk.pub")]}))
    srv.queue = _queue(100)
    client = TestClient(create_app(srv))
    return srv, client, tmp_path


def login(client, user="admin", pw=ADMIN_PW):
    r = client.post("/api/v1/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def seed_alert(srv):
    line = "Dec 24 05:00:01 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.50 port 51122 ssh2"
    return srv.process("raw", line, {"agent": {"id": "agt-x", "name": "web01"}})


def test_auth_required_and_bad_login(env):
    srv, c, _ = env
    assert c.get("/api/v1/alerts").status_code == 401
    assert c.post("/api/v1/auth/login", json={"username": "admin", "password": "nope"}).status_code == 401
    assert c.get("/api/v1/alerts", headers={"Authorization": "Bearer forged"}).status_code == 401
    assert any(e["action"] == "auth.login_failed" for e in srv.store.audit_log())


def test_security_headers_and_console(env):
    _, c, _ = env
    r = c.get("/")
    assert r.status_code == 200 and "DefSIEM" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


def test_alert_triage_flow(env):
    srv, c, _ = env
    alerts = seed_alert(srv)
    assert {a["rule"]["id"] for a in alerts} >= {"DS-AUTH-1001", "DS-AUTH-1002"}
    h = login(c)
    data = c.get("/api/v1/alerts?severity=low,medium", headers=h).json()
    assert data["total"] >= 2
    aid = data["items"][0]["id"]
    r = c.patch(f"/api/v1/alerts/{aid}", json={"status": "acknowledged", "assignee": "admin"}, headers=h)
    assert r.json()["status"] == "acknowledged"
    assert c.patch(f"/api/v1/alerts/{aid}", json={"status": "bogus"}, headers=h).status_code == 422
    assert c.post(f"/api/v1/alerts/{aid}/notes", json={"text": "checked jump host"}, headers=h).status_code == 201
    doc = c.get(f"/api/v1/alerts/{aid}", headers=h).json()
    assert doc["notes"][0]["text"] == "checked jump host"
    assert doc["data"]["source"]["ip"] == "203.0.113.50"
    stats = c.get("/api/v1/stats", headers=h).json()
    assert stats["top_sources"][0]["source_ip"] == "203.0.113.50"


def test_cases(env):
    srv, c, _ = env
    seed_alert(srv)
    h = login(c)
    ids = [a["id"] for a in c.get("/api/v1/alerts", headers=h).json()["items"]]
    case = c.post("/api/v1/cases", json={"title": "Brute force on web01", "severity": "high", "alert_ids": ids},
                  headers=h).json()
    assert len(case["alerts"]) == len(ids)
    closed = c.patch(f"/api/v1/cases/{case['id']}", json={"status": "closed"}, headers=h).json()
    assert closed["status"] == "closed"
    assert all(a["status"] == "closed" for a in closed["alerts"])


def test_rbac(env):
    srv, c, _ = env
    h = login(c)
    assert c.post("/api/v1/users", json={"username": "vic", "password": "short", "role": "viewer"},
                  headers=h).status_code == 422
    assert c.post("/api/v1/users", json={"username": "vic", "password": "Viewer-Passw0rd", "role": "viewer"},
                  headers=h).status_code == 201
    v = login(c, "vic", "Viewer-Passw0rd")
    seed_alert(srv)
    aid = c.get("/api/v1/alerts", headers=v).json()["items"][0]["id"]
    assert c.patch(f"/api/v1/alerts/{aid}", json={"status": "closed"}, headers=v).status_code == 403
    assert c.get("/api/v1/audit", headers=v).status_code == 403
    assert c.post("/api/v1/enrollment-tokens", json={}, headers=v).status_code == 403
    c.post("/api/v1/users/vic/disable", headers=h)
    assert c.get("/api/v1/me", headers=v).status_code == 401


def test_rule_tester(env):
    _, c, _ = env
    h = login(c)
    r = c.post("/api/v1/rules/test", headers=h, json={
        "rule_yaml": "id: LAB-0001\nname: lab\nlevel: 9\nmatch: {field: user.name, equals: admin}",
        "logs": ["Dec 24 05:00:01 h sshd[1]: Failed password for admin from 10.0.0.1 port 1 ssh2",
                 "Dec 24 05:00:01 h sshd[1]: Failed password for bob from 10.0.0.1 port 1 ssh2"]})
    assert r.status_code == 200 and len(r.json()["alerts"]) == 1
    assert c.post("/api/v1/rules/test", headers=h, json={"rule_yaml": "id: x", "logs": ["a"]}).status_code == 422


def test_enrollment_token_and_bundle_upload(env):
    srv, c, tmp = env
    h = login(c)
    tok = c.post("/api/v1/enrollment-tokens", json={"uses": 1}, headers=h).json()["token"]
    assert srv.store.consume_enrollment_token(tok)
    assert not srv.store.consume_enrollment_token(tok)  # single use

    (tmp / "brules").mkdir()
    (tmp / "brules" / "x.yml").write_text(
        "id: BND-0001\nname: bundle rule\nlevel: 12\nmitre: {techniques: [T1071]}\n"
        "match: {field: destination.ip, ioc: ip}\n")
    (tmp / "bintel").mkdir()
    (tmp / "bintel" / "c2.csv").write_text("type,value,source,description\nip,192.0.2.66,lab-feed,c2\n")
    bundle = str(tmp / "u.tar.gz")
    create_bundle(bundle, str(tmp / "bk.pem"), 1, str(tmp / "brules"), str(tmp / "bintel"), description="test")
    with open(bundle, "rb") as fh:
        r = c.post("/api/v1/bundles", headers=h, files={"file": ("u.tar.gz", fh.read())})
    assert r.status_code == 200, r.text
    assert any(rule["id"] == "BND-0001" for rule in c.get("/api/v1/rules", headers=h).json()["items"])
    assert c.get("/api/v1/intel", headers=h).json()["indicators"]["ip"] == 1
    alerts = srv.process("raw", "Dec 24 05:00:04 fw kernel: ACCEPT IN=eth0 OUT=eth1 SRC=10.0.0.5 DST=192.0.2.66 "
                                "PROTO=TCP SPT=5555 DPT=443", {})
    assert {"BND-0001", "DS-TI-7002"} <= {a["rule"]["id"] for a in alerts}
    # replaying the same bundle is refused
    with open(bundle, "rb") as fh:
        assert c.post("/api/v1/bundles", headers=h, files={"file": ("u.tar.gz", fh.read())}).status_code == 422
    assert c.post("/api/v1/bundles", headers=h, files={"file": ("x", io.BytesIO(b"garbage"))}).status_code == 422


def test_metrics_endpoint(env):
    srv, c, _ = env
    seed_alert(srv)
    body = c.get("/metrics").text
    assert "defsiem_alerts_total" in body and "defsiem_rules_loaded" in body


def test_bootstrap_secrets_from_env_ignore_trailing_newline(server_cfg, monkeypatch):
    monkeypatch.setenv("DEFSIEM_ADMIN_PASSWORD", ADMIN_PW + "\n")
    monkeypatch.setenv("DEFSIEM_ENROLLMENT_TOKEN", "abc123token\n")
    srv = DefSIEMServer(server_cfg())
    assert srv.store.consume_enrollment_token("abc123token")
    srv.queue = _queue(10)
    assert login(TestClient(create_app(srv)))
