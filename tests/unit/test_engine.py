
import pytest
import yaml

from defsiem.decoders import decode
from defsiem.engine import Engine, RuleError, compile_rule, load_rules
from defsiem.intel import IntelStore
from defsiem.server.core import BUILTIN_RULES


def rule(text, intel=None):
    return compile_rule(yaml.safe_load(text), intel or IntelStore(), "test")


def ssh_fail(sec, ip="198.51.100.66", user="root"):
    return decode(f"Dec 24 05:{sec // 60:02d}:{sec % 60:02d} h sshd[1]: Failed password for {user} from {ip} port 4000 ssh2")


def test_builtin_pack_compiles_with_unique_ids():
    rules = load_rules([BUILTIN_RULES], IntelStore())
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids)) >= 30
    assert all(r.mitre["techniques"] for r in rules), "every built-in rule maps to ATT&CK"


def test_single_rule_and_summary():
    r = rule("""
id: T-0001
name: fail
level: 5
summary: "fail from {source.ip} for {user.name}"
match: {all: [{field: event.module, equals: sshd}, {field: event.outcome, equals: failure}]}
""")
    alerts = Engine([r]).process(ssh_fail(1))
    assert len(alerts) == 1
    a = alerts[0]
    assert a["rule"]["summary"] == "fail from 198.51.100.66 for root"
    assert a["rule"]["severity"] == "low"
    assert a["full_log"].startswith("Dec 24")
    assert a["source"]["ip"] == "198.51.100.66"


def test_threshold_fires_once_then_suppresses():
    r = rule("""
id: T-0002
name: brute
level: 10
match: {field: event.outcome, equals: failure}
threshold: {count: 5, within: 1m, group_by: [source.ip], suppress: 10m}
""")
    e = Engine([r])
    fired = [a for s in range(20) for a in e.process(ssh_fail(s))]
    assert len(fired) == 1
    assert fired[0]["correlation"]["count"] == 5
    # a different source has its own window
    other = [a for s in range(5) for a in e.process(ssh_fail(30 + s, ip="198.51.100.77"))]
    assert len(other) == 1


def test_threshold_window_expires():
    r = rule("""
id: T-0003
name: slow
level: 10
match: {field: event.outcome, equals: failure}
threshold: {count: 3, within: 30s, group_by: [source.ip]}
""")
    e = Engine([r])
    assert not [a for s in (0, 40, 80) for a in e.process(ssh_fail(s))]


def test_distinct_threshold_password_spraying():
    r = rule("""
id: T-0004
name: spray
level: 11
match: {field: event.outcome, equals: failure}
threshold: {count: 4, within: 5m, group_by: [source.ip], distinct: user.name}
""")
    e = Engine([r])
    assert not [a for s in range(10) for a in e.process(ssh_fail(s, user="same"))]
    hits = [a for i, u in enumerate(["a", "b", "c", "d"]) for a in e.process(ssh_fail(20 + i, user=u))]
    assert len(hits) == 1
    assert hits[0]["correlation"]["distinct_count"] == 4


def test_sequence_brute_force_then_success():
    rules = load_rules([BUILTIN_RULES], IntelStore())
    e = Engine([r for r in rules if r.id == "DS-AUTH-1005"])
    alerts = [a for s in range(6) for a in e.process(ssh_fail(s))]
    assert not alerts
    ok = decode("Dec 24 05:00:30 h sshd[1]: Accepted password for root from 198.51.100.66 port 4000 ssh2")
    alerts = e.process(ok)
    assert len(alerts) == 1 and alerts[0]["correlation"]["type"] == "sequence"
    # success from a source without prior failures does not fire
    ok2 = decode("Dec 24 05:00:31 h sshd[1]: Accepted password for root from 10.0.0.9 port 4000 ssh2")
    assert not e.process(ok2)


def test_ioc_match_attaches_indicator():
    intel = IntelStore()
    intel.add("ip", "198.51.100.0/24", "feed-x", "test range")
    r = rule("""
id: T-0005
name: ti
level: 12
match: {field: source.ip, ioc: ip}
""", intel)
    alerts = Engine([r], intel).process(ssh_fail(1))
    assert alerts and alerts[0]["threat"]["indicator"][0]["source"] == "feed-x"


def test_suppress_by_is_per_entity():
    r = rule("""
id: T-0006
name: s
level: 5
match: {field: event.outcome, equals: failure}
suppress: 10m
suppress_by: [source.ip]
""")
    e = Engine([r])
    a1 = e.process(ssh_fail(1, ip="10.0.0.1"))
    a2 = e.process(ssh_fail(2, ip="10.0.0.1"))
    a3 = e.process(ssh_fail(3, ip="10.0.0.2"))
    assert len(a1) == 1 and not a2 and len(a3) == 1


def test_cidr_not_and_operators():
    r = rule("""
id: T-0007
name: external
level: 12
match:
  all:
    - {field: source.ip, exists: true}
    - not: {field: source.ip, cidr: [10.0.0.0/8]}
    - {field: source.port, gte: 1024}
""")
    e = Engine([r])
    assert e.process(ssh_fail(1, ip="203.0.113.1"))
    assert not e.process(ssh_fail(2, ip="10.1.2.3"))


@pytest.mark.parametrize("bad", [
    "id: x\nname: n\nmatch: {field: a, equals: 1}",                       # id too short
    "id: T-1000\nlevel: 99\nmatch: {field: a, equals: 1}",                 # level range
    "id: T-1000\nmatch: {field: a}",                                       # no operator
    "id: T-1000\nmatch: {field: a, regex: '('}",                           # bad regex
    "id: T-1000\nmatch: {field: a, equals: 1}\nthreshold: {count: 1}",     # threshold too small
    "id: T-1000\nmatch: {field: a, equals: 1}\nbogus: 1",                  # unknown key
    "id: T-1000\nsequence: {steps: [{match: {field: a, equals: 1}}]}",     # sequence < 2 steps
])
def test_invalid_rules_are_rejected(bad):
    with pytest.raises(RuleError):
        rule(bad)


def test_broken_rule_does_not_stop_pipeline():
    good = rule("id: T-2000\nname: g\nlevel: 3\nmatch: {field: event.module, equals: sshd}")
    bad = rule("id: T-2001\nname: b\nlevel: 3\nmatch: {field: event.module, equals: sshd}")
    bad.matcher = lambda ev, ctx: 1 / 0
    assert len(Engine([bad, good]).process(ssh_fail(1))) == 1


def test_end_to_end_attack_story():
    intel = IntelStore()
    e = Engine(load_rules([BUILTIN_RULES], intel), intel)
    lines = [f"Dec 24 05:00:{s:02d} web01 sshd[1]: Failed password for invalid user u{s} from 198.51.100.66 port 4{s:03d} ssh2"
             for s in range(12)]
    lines.append("Dec 24 05:00:40 web01 sshd[1]: Accepted password for u3 from 198.51.100.66 port 5000 ssh2")
    lines.append("Dec 24 05:01:00 web01 sudo:       u3 : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash")
    lines.append("Dec 24 05:01:10 web01 usermod[5]: add 'u3' to group 'wheel'")
    ids = {a["rule"]["id"] for line in lines for a in e.process(decode(line))}
    assert {"DS-AUTH-1002", "DS-AUTH-1003", "DS-AUTH-1004", "DS-AUTH-1005", "DS-AUTH-1007",
            "DS-PRIV-2001", "DS-IAM-3002"} <= ids
