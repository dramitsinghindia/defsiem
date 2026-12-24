"""Regression tests for defects found during correctness/security testing."""
import asyncio
import io
import json
import subprocess
import tarfile
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from defsiem import airgap
from defsiem.agent.collectors import Journald
from defsiem.agent.spool import Spool
from defsiem.agent.windows_eventlog import EventLogChannel
from defsiem.airgap import (BundleError, apply_bundle, create_bundle, keygen, load_private,
                             load_public_keys, read_bundle)
from defsiem.config import load_server_config, read_secret, split_hostport
from defsiem.decoders import decode
from defsiem.engine import Engine, RuleError, compile_rule
from defsiem.intel import IntelStore
from defsiem.schema import get_field, iso_ts, parse_ts
from defsiem.server import api as api_module
from defsiem.server.api import create_app
from defsiem.server.core import DefSIEMServer
from defsiem.store import Store


# ---------------------------------------------------------------- helpers
def _write_tar(path, entries):
    with tarfile.open(path, "w:gz") as tout:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tout.addfile(info, io.BytesIO(data))

def _queue(maxsize):
    """asyncio.Queue for tests that drive the API outside a running loop.

    Python 3.9 binds a queue to the current event loop at construction, and
    get_event_loop() fails once an earlier test's asyncio.run() cleared it.
    """
    asyncio.set_event_loop(asyncio.new_event_loop())
    return asyncio.Queue(maxsize=maxsize)



def _rewrite_signed(src, dst, key_path, mutate):
    with tarfile.open(src, "r:gz") as tin:
        members = {m.name: tin.extractfile(m).read() for m in tin.getmembers()}
    manifest = json.loads(members["manifest.json"])
    mutate(manifest)
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    members["manifest.json"] = manifest_bytes
    members["manifest.sig"] = load_private(key_path).sign(manifest_bytes)
    _write_tar(dst, list(members.items()))


@pytest.fixture
def signing_keys(tmp_path):
    keygen(str(tmp_path / "k.pem"), str(tmp_path / "k.pub"))
    return tmp_path


@pytest.fixture
def bundle_source(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text(
        "id: REG-0001\nname: r\nlevel: 5\nmatch: {field: event.module, equals: test}\n")
    return tmp_path


@pytest.fixture
def api_env(server_cfg, tmp_path, monkeypatch):
    monkeypatch.setenv("DEFSIEM_ADMIN_PASSWORD", "Adm1n-Passw0rd!")
    srv = DefSIEMServer(server_cfg(bundles={"trust_keys": []}))
    srv.queue = _queue(100)
    client = TestClient(create_app(srv))
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Adm1n-Passw0rd!"})
    assert r.status_code == 200, r.text
    return srv, client, {"Authorization": "Bearer " + r.json()["token"]}


# ---------------------------------------------------------------- airgap
def test_bundle_malformed_manifest_is_bundle_error(signing_keys):
    trusted = load_public_keys([str(signing_keys / "k.pub")])
    for manifest in (b"not json", b"[]", b'{"format": "defsiem-bundle/1"}', b"{}"):
        bad = str(signing_keys / "bad.tgz")
        _write_tar(bad, [("manifest.json", manifest), ("manifest.sig", b"x")])
        with pytest.raises(BundleError):
            read_bundle(bad, trusted)


def test_bundle_rejects_unsafe_member_names(signing_keys):
    trusted = load_public_keys([str(signing_keys / "k.pub")])
    names = ["rules/C:/evil", "rules/C:evil", "rules/a:b", "rules/CON", "rules/./x",
             "rules/trail.", "rules/aux.txt", "rules/back\\slash"]
    for name in names:
        bad = str(signing_keys / "bad.tgz")
        _write_tar(bad, [("manifest.json", b"{}"), ("manifest.sig", b"x"), (name, b"x")])
        with pytest.raises(BundleError, match="unsafe bundle member"):
            read_bundle(bad, trusted)


def test_bundle_rejects_duplicate_members_and_size_limits(signing_keys, bundle_source, monkeypatch):
    out = str(signing_keys / "b.tgz")
    create_bundle(out, str(signing_keys / "k.pem"), 1, str(bundle_source / "rules"))
    trusted = load_public_keys([str(signing_keys / "k.pub")])

    dup = str(signing_keys / "dup.tgz")
    _write_tar(dup, [("manifest.json", b"{}"), ("manifest.sig", b"x"), ("manifest.json", b"{}")])
    with pytest.raises(BundleError, match="duplicate member"):
        read_bundle(dup, trusted)

    for attr, value, match in (("MAX_ARCHIVE_BYTES", 1, "archive exceeds size limit"),
                               ("MAX_MEMBER_BYTES", 1, "exceeds size limit"),
                               ("MAX_TOTAL_BYTES", 1, "uncompressed size limit"),
                               ("MAX_MANIFEST_BYTES", 1, "manifest.json exceeds size limit")):
        with monkeypatch.context() as m:
            m.setattr(airgap, attr, value)
            with pytest.raises(BundleError, match=match):
                read_bundle(out, trusted)


def test_bundle_rejects_malformed_signed_manifest_fields(signing_keys, bundle_source):
    key = str(signing_keys / "k.pem")
    out = str(signing_keys / "b.tgz")
    create_bundle(out, key, 1, str(bundle_source / "rules"))
    trusted = load_public_keys([str(signing_keys / "k.pub")])
    mutations = [
        (lambda m: m.pop("sequence"), "sequence"),
        (lambda m: m.__setitem__("sequence", "2"), "sequence"),
        (lambda m: m.__setitem__("sequence", -1), "sequence"),
        (lambda m: m.__setitem__("sequence", True), "sequence"),
        (lambda m: m.pop("files"), "files"),
        (lambda m: m.__setitem__("files", []), "files"),
    ]
    for mutate, match in mutations:
        bad = str(signing_keys / "bad.tgz")
        _rewrite_signed(out, bad, key, mutate)
        with pytest.raises(BundleError, match=match):
            read_bundle(bad, trusted)


def test_bundle_archive_bytes_are_reproducible(tmp_path, monkeypatch):
    key = str(tmp_path / "k.pem")
    keygen(key, str(tmp_path / "k.pub"))
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text("id: REP-0001\nname: r\nmatch: {field: a, equals: 1}\n")
    monkeypatch.setattr(airgap.time, "strftime", lambda *a, **k: "2026-01-01T00:00:00Z")
    a, b = str(tmp_path / "a.tgz"), str(tmp_path / "b.tgz")
    create_bundle(a, key, 1, str(rules))
    create_bundle(b, key, 1, str(rules))
    assert Path(a).read_bytes() == Path(b).read_bytes()
    with tarfile.open(a, "r:gz") as tar:
        for m in tar.getmembers():
            assert (m.mtime, m.uid, m.gid) == (0, 0, 0)


def test_bundle_source_date_epoch_sets_created_and_rejects_bad_values(
        tmp_path, monkeypatch):
    key = str(tmp_path / "k.pem")
    keygen(key, str(tmp_path / "k.pub"))
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text("id: REP-0002\nname: r\nmatch: {field: a, equals: 1}\n")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    out = str(tmp_path / "b.tgz")
    manifest = create_bundle(out, key, 1, str(rules))
    assert manifest["created"] == "2023-11-14T22:13:20Z"
    stored, _ = read_bundle(out, load_public_keys([str(tmp_path / "k.pub")]))
    assert stored["created"] == manifest["created"]
    for bad in ("", "not-a-number", "-1", "1.5"):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", bad)
        with pytest.raises(BundleError, match="SOURCE_DATE_EPOCH"):
            create_bundle(out, key, 1, str(rules))


def test_apply_bundle_rolls_back_all_sections_on_install_failure(
        signing_keys, bundle_source, tmp_path, monkeypatch):
    intel_src = bundle_source / "intel"
    intel_src.mkdir()
    (intel_src / "i.csv").write_text("type,value\nip,203.0.113.9\n")
    out = str(tmp_path / "b.tgz")
    create_bundle(out, str(signing_keys / "k.pem"), 2, str(bundle_source / "rules"), str(intel_src))
    trusted = load_public_keys([str(signing_keys / "k.pub")])
    rules_dst, intel_dst, pkg_dst = tmp_path / "dst_rules", tmp_path / "dst_intel", tmp_path / "dst_pkg"
    for root in (rules_dst, intel_dst):
        (root / "bundle").mkdir(parents=True)
        (root / "bundle" / "old.txt").write_text("keep")
    target_intel = intel_dst / "bundle"
    real_replace = airgap.os.replace

    def flaky_replace(src, dst):
        if Path(dst) == target_intel and Path(src).name.startswith(".bundle-"):
            raise OSError("simulated install failure")
        return real_replace(src, dst)

    monkeypatch.setattr(airgap.os, "replace", flaky_replace)
    with pytest.raises(OSError, match="simulated install failure"):
        apply_bundle(out, trusted, 0, str(rules_dst), str(intel_dst), str(pkg_dst))
    assert (rules_dst / "bundle" / "old.txt").read_text() == "keep"
    assert (intel_dst / "bundle" / "old.txt").read_text() == "keep"
    assert not list(rules_dst.glob(".bundle-*")) and not list(intel_dst.glob(".bundle-*"))


# ---------------------------------------------------------------- rules / engine
def _rule(text):
    import yaml
    return compile_rule(yaml.safe_load(text), IntelStore(), "test")


@pytest.mark.parametrize("text", [
    "id: T-0001\nmatch: {all: [{field: a, equals: 1}], any: [{field: b, equals: 2}]}",
    "id: T-0001\nmatch: {all: [{field: a, equals: 1}], extra: true}",
    "id: T-0001\nmatch: {not: {field: a, equals: 1}, extra: true}",
    "id: T-0001\nmatch: {field: a, exists: 'yes'}",
    "id: T-0001\nmatch: {field: [1], equals: 1}",
    "id: T-0001\nmatch: {field: a, equals: 1}\nthreshold: nope",
    "id: T-0001\nmatch: {field: a, equals: 1}\nthreshold: {count: 0}",
    "id: T-0001\nmatch: {field: a, equals: 1}\nthreshold: {count: 2.5}",
    "id: T-0001\nmatch: {field: a, equals: 1}\nlevel: 5.5",
    "id: T-0001\nmatch: {field: a, equals: 1}\nthreshold: {count: 2, bogus: 1}",
    "id: T-0001\nmatch: {field: a, equals: 1}\nthreshold: {count: 2, within: 5x}",
    "id: T-0001\nsequence: {steps: [{match: {field: a, equals: 1}}]}",
    "id: T-0001\nsequence: nope",
    "id: T-0001\nsequence: {bogus: 1, steps: [{match: {field: a, equals: 1}}, {match: {field: b, equals: 1}}]}",
    "id: T-0001\nmatch: {field: a, equals: 1}\nmitre: [T1110]",
])
def test_rule_compiler_rejects_invalid_schema(text):
    with pytest.raises(RuleError):
        _rule(text)


def test_rule_loader_wraps_yaml_errors(tmp_path):
    from defsiem.engine import load_rules
    bad = tmp_path / "bad.yml"
    bad.write_text("id: [unclosed\n")
    with pytest.raises(RuleError, match="invalid YAML"):
        load_rules([str(tmp_path)], IntelStore())


# ---------------------------------------------------------------- decoders
def test_decoders_tolerate_invalid_timestamps():
    ev = decode("Feb 30 05:00:01 web01 sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2")
    assert get_field(ev, "event.action") == "password_failed"
    assert parse_ts(ev["@timestamp"]) is not None

    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID>"
           "<TimeCreated SystemTime='2026-99-99T99:99:99.0000000Z'/><EventRecordID>1</EventRecordID>"
           "<Channel>Security</Channel><Computer>WS01</Computer></System><EventData>"
           "<Data Name='TargetUserName'>bob</Data><Data Name='IpAddress'>10.0.0.9</Data></EventData></Event>")
    ev = decode(xml, {"format": "windows_xml"})
    assert get_field(ev, "event.module") == "windows"
    assert parse_ts(ev["@timestamp"]) is not None

    ev = decode(json.dumps({"@timestamp": "not-a-date", "event": {"action": "x"}}), {"format": "json"})
    assert ev["@timestamp"] != "not-a-date"
    assert parse_ts(ev["@timestamp"]) is not None


# ---------------------------------------------------------------- collectors
def test_journald_survives_malformed_entries(monkeypatch, tmp_path):
    lines = [
        json.dumps(["not", "a", "dict"]),
        json.dumps({"__CURSOR": "c1", "MESSAGE": "ok", "__REALTIME_TIMESTAMP": "bad",
                    "SYSLOG_IDENTIFIER": "sshd", "_HOSTNAME": "h"}),
        json.dumps({"__CURSOR": "c2", "MESSAGE": [65, 66], "__REALTIME_TIMESTAMP": "1700000000000000"}),
        json.dumps({"__CURSOR": "c3", "MESSAGE": [-1, 999], "__REALTIME_TIMESTAMP": str(10 ** 30)}),
        json.dumps({"__CURSOR": "c4", "MESSAGE": "last", "__REALTIME_TIMESTAMP": "0"}),
    ]

    class Result:
        stdout = "\n".join(lines)

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Result())
    spool = Spool(str(tmp_path / "spool.db"))
    out = Journald(spool).poll()
    assert len(out) == 4
    assert any("AB" in r["raw"] for r in out)
    assert spool.kv_get("journald.cursor") == "c4"


def test_journald_probe_timeout_is_not_fatal(monkeypatch, tmp_path):
    calls = {"n": 0}

    def fake_run(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return type("R", (), {"stdout": ""})()
        raise subprocess.TimeoutExpired(args[0], 30)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert Journald(Spool(str(tmp_path / "spool.db"))).poll() == []


def test_windows_eventlog_skips_event_without_record_id(tmp_path):
    bad_xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
               "<EventID>4625</EventID></System></Event>")

    class NoRidApi:
        def query(self, channel, xpath, flags):
            return iter([bad_xml])

    spool = Spool(str(tmp_path / "s.db"))
    ch = EventLogChannel(spool, "Security", start="beginning", api=NoRidApi())
    assert ch.poll() == 0
    assert spool.depth() == 0


# ---------------------------------------------------------------- server core
class FakeWriter:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    def get_extra_info(self, name, default=None):
        if name == "peername":
            return ("127.0.0.1", 12345)
        return default

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        pass

    def close(self):
        self.closed = True


def test_handle_agent_rejects_malformed_messages(server_cfg):
    async def scenario():
        srv = DefSIEMServer(server_cfg())
        srv.store.register_agent("agt-test", "web", "fp", "127.0.0.1")
        srv.queue = _queue(10)
        srv._peer_agent = lambda writer: srv.store.get_agent("agt-test")
        reader = asyncio.StreamReader()
        lines = [
            b"not json\n",
            b'"scalar"\n',
            json.dumps({"type": "hello", "agent": "not-a-dict"}).encode() + b"\n",
            json.dumps({"type": "batch", "seq": 1, "records": ["bad"]}).encode() + b"\n",
            json.dumps({"type": "batch", "seq": 2, "records": [{"ctx": 5, "raw": "x"}]}).encode() + b"\n",
            json.dumps({"type": "batch", "seq": 3, "records": [
                {"raw": "Dec 24 05:00:01 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2"}
            ]}).encode() + b"\n",
        ]
        reader.feed_data(b"".join(lines))
        reader.feed_eof()
        writer = FakeWriter()
        await srv.handle_agent(reader, writer)
        return srv, writer, srv.store.get_agent("agt-test")

    srv, writer, agent = asyncio.run(scenario())
    out = writer.data.decode()
    assert out.count('"error":"invalid batch"') == 2
    assert '"type":"ack","seq":3' in out
    assert '"type":"welcome"' in out
    assert srv.queue.qsize() == 1
    assert agent["events_received"] == 1
    assert writer.closed


def test_enroll_invalid_csr_does_not_consume_token(server_cfg):
    async def scenario():
        srv = DefSIEMServer(server_cfg())
        token = srv.store.create_enrollment_token("test", uses=1)
        reader = asyncio.StreamReader()
        msg = {"type": "enroll", "name": "host", "token": token, "csr": "not a csr"}
        reader.feed_data(json.dumps(msg).encode() + b"\n")
        reader.feed_eof()
        writer = FakeWriter()
        await srv.handle_enroll(reader, writer)
        return srv, token, writer

    srv, token, writer = asyncio.run(scenario())
    assert "invalid csr" in writer.data.decode()
    assert srv.store.consume_enrollment_token(token)
    # Failure window expires instead of blocking a NAT peer forever.
    key = srv._enroll_key("peer")
    for _ in range(10):
        srv.store.throttle_failure(key, 10, 900.0, now=time.time() - 3600)
    assert not srv._enroll_blocked("peer")


def test_process_guards_malformed_payloads(server_cfg):
    srv = DefSIEMServer(server_cfg(outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}}))
    event = {"@timestamp": "2026-12-24T05:00:00.000+0000", "event": "scalar", "host": "scalar",
             "observer": 5, "source": "bad", "user": {"name": "alice"}}
    seen = []
    srv.outputs.event = seen.append
    assert srv.process("event", event, {"agent": {"id": "agt-a", "name": "host"}}) == []
    assert seen[0]["event"]["kind"] == "event"
    assert seen[0]["observer"]["site"] == srv.cfg["site"]
    with pytest.raises(ValueError):
        srv.process("event", "not-a-mapping", {})


def test_stop_drains_queue_before_cancelling_workers(server_cfg):
    async def scenario():
        cfg = server_cfg(listen={"agents": None, "enrollment": None, "syslog_tcp": None, "syslog_udp": None},
                         outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}})
        srv = DefSIEMServer(cfg)
        await srv.start()
        line = ("Dec 24 05:00:01 web01 sshd[1]: Failed password for invalid user admin "
                "from 203.0.113.50 port 51122 ssh2")
        for _ in range(5):
            assert srv.submit(("raw", line, {"agent": {"id": "agt-x", "name": "web01"}}))
        await srv.stop()
        return srv

    srv = asyncio.run(scenario())
    total, _ = srv.store.list_alerts()
    assert total >= 10
    assert srv.metrics["events_processed"] == 5


def test_start_failure_cleans_up_listeners_and_tasks(server_cfg, monkeypatch):
    async def scenario():
        cfg = server_cfg(
            listen={"agents": "127.0.0.1:0", "enrollment": "127.0.0.1:0",
                    "syslog_tcp": None, "syslog_udp": None},
            outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}})
        srv = DefSIEMServer(cfg)
        real_start_server = asyncio.start_server
        calls = {"n": 0}

        async def flaky(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("bind failed")
            return await real_start_server(*args, **kwargs)

        monkeypatch.setattr(asyncio, "start_server", flaky)
        with pytest.raises(OSError, match="bind failed"):
            await srv.start()
        return srv

    srv = asyncio.run(scenario())
    assert srv._servers == []
    assert srv._tasks == []


def test_rule_tester_rejects_bad_yaml_and_oversized_logs(server_cfg, monkeypatch):
    srv = DefSIEMServer(server_cfg(outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}}))
    with pytest.raises(RuleError, match="invalid YAML"):
        srv.test_rule("id: [unclosed", None, ["a"])
    monkeypatch.setattr("defsiem.server.core.MAX_LINE", 10)
    rule = "id: LAB-0001\nname: lab\nmatch: {field: a, equals: 1}"
    with pytest.raises(RuleError, match="size limit"):
        srv.test_rule(rule, None, ["x" * 11])


# ---------------------------------------------------------------- API
def test_rule_test_api_returns_422_for_bad_yaml(api_env):
    _, c, h = api_env
    r = c.post("/api/v1/rules/test", headers=h, json={"rule_yaml": "id: [unclosed", "logs": ["a"]})
    assert r.status_code == 422


def test_alerts_negative_hours_is_clamped(api_env):
    srv, c, h = api_env
    line = ("Dec 24 05:00:01 web01 sshd[1]: Failed password for invalid user admin "
            "from 203.0.113.50 port 51122 ssh2")
    srv.process("raw", line, {"agent": {"id": "agt-x", "name": "web01"}})
    r = c.get("/api/v1/alerts?hours=-5", headers=h)
    assert r.status_code == 200
    assert r.json()["total"] >= 2


def test_cases_reject_unknown_alert_ids(api_env):
    _, c, h = api_env
    r = c.post("/api/v1/cases", headers=h, json={"title": "missing alerts", "alert_ids": ["does-not-exist"]})
    assert r.status_code == 404
    assert c.get("/api/v1/cases", headers=h).json()["items"] == []
    case = c.post("/api/v1/cases", headers=h, json={"title": "valid case"}).json()
    r = c.patch(f"/api/v1/cases/{case['id']}", headers=h, json={"add_alert_ids": ["does-not-exist"]})
    assert r.status_code == 404


def test_metrics_labels_are_escaped(api_env):
    srv, c, _ = api_env
    srv.cfg["site"] = 'dc"}evil'
    r = c.get("/metrics")
    assert r.status_code == 200
    assert 'site="dc\\"}evil"' in r.text
    assert 'site="dc"}evil"' not in r.text


def test_bundle_upload_size_limit(api_env, monkeypatch):
    _, c, h = api_env
    monkeypatch.setattr("defsiem.server.api.MAX_ARCHIVE_BYTES", 10)
    r = c.post("/api/v1/bundles", headers=h, files={"file": ("x.tar.gz", b"x" * 20)})
    assert r.status_code == 422


# ---------------------------------------------------------------- store / config
def _alert(aid, summary):
    return {"id": aid, "@timestamp": iso_ts(),
            "rule": {"id": "R1", "name": "rule", "level": 5, "severity": "low", "summary": summary},
            "agent": {"id": "a", "name": "h"}}


def test_store_search_escapes_like_wildcards(tmp_path):
    store = Store(str(tmp_path / "s.db"))
    for aid, summary in (("a1", "value abc%def here"), ("a2", "value abcXdef here"),
                         ("a3", "name a_b"), ("a4", "name axb")):
        store.insert_alert(_alert(aid, summary))
    assert {r["id"] for r in store.list_alerts(q="abc%def")[1]} == {"a1"}
    assert {r["id"] for r in store.list_alerts(q="a_b")[1]} == {"a3"}


def test_store_throttle_persists_caps_and_expires(tmp_path):
    path = str(tmp_path / "s.db")
    store = Store(path)
    now = 1_700_000_000.0
    for i in range(10):
        store.throttle_failure("login\0ip\0admin", 3, 60.0, now=now + i)
    assert store.throttle_blocked("login\0ip\0admin", 3, 60.0, now=now + 10)
    assert not store.throttle_blocked("login\0ip\0other", 3, 60.0, now=now + 10)
    # At most `limit` rows are retained per bucket.
    rows = store._rows("SELECT COUNT(*) AS n FROM auth_throttle WHERE bucket = ?",
                       ("login\0ip\0admin",))
    assert rows[0]["n"] == 3
    store.close()

    reopened = Store(path)
    second = Store(path)  # separate connection/process sharing the same SQLite DB
    try:
        assert reopened.throttle_blocked("login\0ip\0admin", 3, 60.0, now=now + 58)
        assert second.throttle_blocked("login\0ip\0admin", 3, 60.0, now=now + 58)
        # Every retained failure has expired after the rolling window.
        assert not reopened.throttle_blocked("login\0ip\0admin", 3, 60.0, now=now + 70)
        reopened.throttle_failure("login\0ip\0admin", 3, 60.0, now=now + 130)
        assert not reopened.throttle_blocked("login\0ip\0admin", 3, 60.0, now=now + 130)
        reopened.throttle_failure("login\0ip\0admin", 3, 60.0, now=now + 131)
        reopened.throttle_failure("login\0ip\0admin", 3, 60.0, now=now + 132)
        assert second.throttle_blocked("login\0ip\0admin", 3, 60.0, now=now + 132)
        reopened.throttle_reset("login\0ip\0admin")
        assert not second.throttle_blocked("login\0ip\0admin", 3, 60.0, now=now + 132)
    finally:
        second.close()
        reopened.close()


def test_store_enrollment_token_expiry_and_disabled_user(tmp_path):
    store = Store(str(tmp_path / "s.db"))
    expired = store.create_enrollment_token("test", ttl_hours=-1)
    assert not store.consume_enrollment_token(expired)
    tok = store.create_enrollment_token("test", uses=2)
    assert store.consume_enrollment_token(tok)
    assert store.consume_enrollment_token(tok)
    assert not store.consume_enrollment_token(tok)
    store.upsert_user("alice", "h1", "analyst")
    store.set_user_disabled("alice", True)
    store.upsert_user("alice", "h2", "admin")
    row = store.get_user("alice")
    assert row["role"] == "admin" and row["disabled"] == 1


def test_config_validation_and_secret_stripping(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFSIEM_TEST_SECRET", "s3cret\n")
    assert read_secret(env="DEFSIEM_TEST_SECRET") == "s3cret"
    cfg = load_server_config(None, {"data_dir": str(tmp_path / "data"),
                                     "rules": {"dirs": str(tmp_path / "rules")}})
    assert cfg["rules"]["dirs"] == [str(tmp_path / "rules")]
    with pytest.raises(ValueError, match="rules"):
        load_server_config(None, {"data_dir": str(tmp_path / "data"), "rules": "not-a-mapping"})
    with pytest.raises(ValueError, match="host:port"):
        split_hostport("host:notaport")
    with pytest.raises(ValueError, match="range"):
        split_hostport("host:70000")
    assert split_hostport("127.0.0.1:1514") == ("127.0.0.1", 1514)


# ---------------------------------------------------------------- auth / API
def test_login_is_throttled_after_repeated_failures(api_env, monkeypatch):
    _, c, _ = api_env
    monkeypatch.setattr(api_module, "LOGIN_MAX_FAILURES", 3)
    monkeypatch.setattr(api_module, "LOGIN_FAILURE_WINDOW", 60.0)
    for _ in range(3):
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong-password"})
        assert r.status_code == 401
    r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "Adm1n-Passw0rd!"})
    assert r.status_code == 429
    assert r.headers["retry-after"] == "60"
    # Another account is not locked out by failures against 'admin'.
    r = c.post("/api/v1/auth/login", json={"username": "nobody", "password": "wrong-password"})
    assert r.status_code == 401


def test_login_throttle_survives_server_restart(server_cfg, monkeypatch):
    monkeypatch.setenv("DEFSIEM_ADMIN_PASSWORD", "Adm1n-Passw0rd!")
    monkeypatch.setattr(api_module, "LOGIN_MAX_FAILURES", 3)
    monkeypatch.setattr(api_module, "LOGIN_FAILURE_WINDOW", 60.0)
    cfg = server_cfg(outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}})
    srv = DefSIEMServer(cfg)
    try:
        client = TestClient(create_app(srv))
        for _ in range(3):
            assert client.post("/api/v1/auth/login",
                               json={"username": "admin", "password": "wrong-password"}).status_code == 401
    finally:
        srv.store.close()
    srv = DefSIEMServer(cfg)
    try:
        client = TestClient(create_app(srv))
        r = client.post("/api/v1/auth/login",
                        json={"username": "admin", "password": "Adm1n-Passw0rd!"})
        assert r.status_code == 429
    finally:
        srv.store.close()


def test_enrollment_throttle_persists_across_server_restart(server_cfg, monkeypatch):
    from defsiem import pki
    cfg = server_cfg(outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}})
    monkeypatch.setattr(DefSIEMServer, "ENROLL_MAX_FAILURES", 2)
    monkeypatch.setattr(DefSIEMServer, "ENROLL_FAILURE_WINDOW", 60.0)
    csr = pki.build_csr(pki.new_key(), "host").decode()

    def attempt(srv):
        async def run():
            reader = asyncio.StreamReader()
            msg = {"type": "enroll", "name": "host", "token": "bad-token", "csr": csr}
            reader.feed_data(json.dumps(msg).encode() + b"\n")
            reader.feed_eof()
            writer = FakeWriter()
            await srv.handle_enroll(reader, writer)
            return writer.data.decode()
        return asyncio.run(run())

    srv = DefSIEMServer(cfg)
    try:
        for _ in range(2):
            assert "invalid or expired enrollment token" in attempt(srv)
        assert srv._enroll_blocked("127.0.0.1")
    finally:
        srv.store.close()

    srv = DefSIEMServer(cfg)
    try:
        assert srv._enroll_blocked("127.0.0.1")
        assert "too many failed attempts" in attempt(srv)
    finally:
        srv.store.close()


def test_bootstrap_enrollment_token_survives_restart_and_revokes(
        server_cfg, monkeypatch, tmp_path):
    monkeypatch.setenv("DEFSIEM_ADMIN_PASSWORD", "Adm1n-Passw0rd!")
    token = "bootstrap-token-" + "x" * 32
    monkeypatch.setenv("DEFSIEM_ENROLLMENT_TOKEN", token)
    cfg = server_cfg(outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}})
    srv = DefSIEMServer(cfg)
    try:
        rows = [t for t in srv.store.list_tokens() if t["description"] == "bootstrap (environment)"]
        assert len(rows) == 1
        uses, expires = rows[0]["uses_left"], rows[0]["expires"]
        assert srv.store.consume_enrollment_token(token)
        assert srv.store.list_tokens()[0]["uses_left"] == uses - 1
    finally:
        srv.store.close()

    # Restarting with the same env secret must not replenish/reset the token.
    srv = DefSIEMServer(cfg)
    try:
        row = next(t for t in srv.store.list_tokens() if t["description"] == "bootstrap (environment)")
        assert row["uses_left"] == uses - 1
        assert row["expires"] == expires
    finally:
        srv.store.close()

    # Removing the env secret revokes the previously bootstrapped token.
    monkeypatch.delenv("DEFSIEM_ENROLLMENT_TOKEN")
    srv = DefSIEMServer(cfg)
    try:
        assert not srv.store.consume_enrollment_token(token)
        assert not [t for t in srv.store.list_tokens() if t["description"] == "bootstrap (environment)"]
    finally:
        srv.store.close()


# ------------------------------------------------------ input normalization
def test_process_normalizes_malformed_event_sections(server_cfg):
    cfg = server_cfg(outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}})
    srv = DefSIEMServer(cfg)
    try:
        rule = compile_rule({"id": "NORM-0001", "name": "norm", "level": 5,
                             "match": {"field": "event.module", "equals": "test"}}, srv.intel, "test")
        srv.engine = Engine([rule], srv.intel, site=srv.cfg["site"])
        seen = []
        srv.outputs.event = seen.append
        alerts = srv.process("event",
                             {"event": {"id": "e1", "module": "test"}, "host": "not-a-map",
                              "agent": 5, "source": "not-a-map", "user": ["x"]},
                             {"agent": {"id": "agt-1", "name": "host1"}})
        assert len(alerts) == 1
        assert seen[0]["host"]["hostname"] == "host1"
        assert seen[0]["agent"]["id"] == "agt-1"
        row = srv.store.list_alerts()[1][0]
        assert row["agent_id"] == "agt-1" and row["host"] == "host1" and row["source_ip"] is None
    finally:
        srv.store.close()


def test_decode_ignores_non_mapping_context_sections():
    ev = decode("plain message", {"agent": "bad", "host": 3, "dataset": "x"})
    assert ev["@timestamp"] and ev["event"]["dataset"] == "x"
    assert "agent" not in ev and "host" not in ev


def test_store_insert_alert_tolerates_malformed_sections(tmp_path):
    store = Store(str(tmp_path / "s.db"))
    store.insert_alert({"id": "bad-1", "@timestamp": iso_ts(), "rule": "oops",
                        "host": "h", "source": 3, "user": [], "agent": None})
    row = store.list_alerts()[1][0]
    assert row["id"] == "bad-1" and row["rule_id"] == "unknown"


def test_group_key_escaping_prevents_field_collisions():
    r = compile_rule({"id": "GRP-0001", "name": "group", "level": 5,
                      "match": {"field": "event.module", "equals": "test"},
                      "threshold": {"count": 2, "within": "1m",
                                    "group_by": ["user.name", "host.hostname"]}},
                     IntelStore(), "test")
    eng = Engine([r])
    base = {"@timestamp": iso_ts(), "event": {"module": "test"}}
    ev1 = dict(base, user={"name": "a|b"}, host={"hostname": "c"})
    ev2 = dict(base, user={"name": "a"}, host={"hostname": "b|c"})
    assert eng.process(ev1) == []
    assert eng.process(ev2) == []
    assert len(eng.process(ev1)) == 1


def test_bundle_sequence_not_recorded_when_reload_fails(
        server_cfg, signing_keys, bundle_source, tmp_path, monkeypatch):
    pub = str(signing_keys / "k.pub")
    cfg = server_cfg(bundles={"trust_keys": [pub]},
                     rules={"builtin": False, "dirs": [str(tmp_path / "rules")]},
                     intel_dir=str(tmp_path / "intel"),
                     outputs={"file": {"enabled": False}, "opensearch": {"enabled": False}})
    srv = DefSIEMServer(cfg)
    try:
        out = str(tmp_path / "b.tgz")
        create_bundle(out, str(signing_keys / "k.pem"), 7, str(bundle_source / "rules"))
        monkeypatch.setattr(srv, "reload_rules", lambda: (_ for _ in ()).throw(RuntimeError("reload failed")))
        with pytest.raises(RuntimeError, match="reload failed"):
            srv.import_bundle(out, "test")
        assert srv.store.kv_get("bundle.sequence") is None
    finally:
        srv.store.close()
