"""Alerts forwarded by Kavach EDR (or any Wazuh manager) as JSON over syslog.

The manager writes ``<pri>date host ossec: {alert}``. The alert is already a
verdict, so the decoder keeps the sender's level and ATT&CK mapping and lifts who,
what and where into the same fields the other decoders use. That is what lets
threat-intel rules and searches see a Kavach alert like any other event.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from ..schema import iso_ts, parse_ts
from .windows import _basename, _hashes

_TACTICS = {
    "reconnaissance": "TA0043", "resource development": "TA0042", "initial access": "TA0001",
    "execution": "TA0002", "persistence": "TA0003", "privilege escalation": "TA0004",
    "defense evasion": "TA0005", "credential access": "TA0006", "discovery": "TA0007",
    "lateral movement": "TA0008", "collection": "TA0009", "command and control": "TA0011",
    "exfiltration": "TA0010", "impact": "TA0040",
}
# Enough of an alert to act on when a relay cut the JSON short.
_CUT = {
    "level": re.compile(r'"rule":\{.*?"level":(\d{1,2})\b'),
    "description": re.compile(r'"rule":\{.*?"description":"((?:[^"\\]|\\.)*)"'),
    "id": re.compile(r'"rule":\{.*?"id":"(\d+)"'),
    "agent": re.compile(r'"agent":\{[^{}]*"name":"([^"]+)"'),
}


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strings(value: Any) -> List[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def _text(value: Any) -> Optional[str]:
    """A scalar as text. Windows values arrive with every backslash doubled."""
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).replace("\\\\", "\\").strip().strip('"')
    return text if text and text != "-" else None


def _first(*values: Any) -> Optional[str]:
    return next((t for t in (_text(v) for v in values) if t), None)


def _argv(execve: Dict[str, Any]) -> Optional[str]:
    args = sorted((int(k[1:]), str(v)) for k, v in execve.items() if re.fullmatch(r"a\d+", k))
    return " ".join(v for _, v in args) or None


def _cut_short(message: str) -> Optional[Dict[str, Any]]:
    found = {k: m.group(1) for k, m in ((k, rx.search(message)) for k, rx in _CUT.items()) if m}
    if "level" not in found or "description" not in found:
        return None
    return {"rule": {"level": found["level"], "description": found["description"], "id": found.get("id")},
            "agent": {"name": found.get("agent")}}


def decode(program: Optional[str], message: str) -> Optional[Dict[str, Any]]:
    """Dotted fields for a forwarded alert, or None when the message is not one."""
    if not message.startswith("{") or (program is not None and not program.startswith("ossec")):
        return None
    try:
        alert = json.loads(message)
    except ValueError:
        alert = _cut_short(message)
    rule = _dict(_dict(alert).get("rule"))
    agent = _dict(_dict(alert).get("agent"))
    try:
        level = int(rule["level"])
    except (KeyError, TypeError, ValueError):
        return None
    if not agent or not rule.get("description"):
        return None

    data = _dict(alert.get("data"))
    win = _dict(_dict(data.get("win")).get("eventdata"))
    audit = _dict(data.get("audit"))
    fim = _dict(alert.get("syscheck"))
    mitre = _dict(rule.get("mitre"))
    hashes = _hashes(_text(win.get("hashes")))
    image = _first(win.get("newProcessName"), win.get("image"), win.get("sourceImage"), audit.get("exe"))
    parent = _first(win.get("parentImage"), win.get("parentProcessName") if win.get("newProcessName") else None)
    logon = win.get("ipAddress") is not None or win.get("logonType") is not None
    user = _first(win.get("targetUserName") if logon else None, win.get("user"), win.get("sourceUser"),
                  win.get("subjectUserName"), data.get("dstuser"), data.get("srcuser"))
    domain, _, name = (user or "").rpartition("\\")
    pid = _first(win.get("newProcessId"), win.get("processId"), audit.get("pid"))
    ts = parse_ts(alert.get("timestamp"))
    tactics = [_TACTICS[t.lower()] for t in _strings(mitre.get("tactic")) if t.lower() in _TACTICS]
    return {
        "@timestamp": iso_ts(ts) if ts else None,
        "event.module": "kavach", "event.dataset": "kavach.alert", "event.category": "endpoint",
        "event.action": "edr_alert", "event.severity": level,
        "host.hostname": _text(agent.get("name")), "host.ip": _text(agent.get("ip")),
        "kavach.alert_id": _text(alert.get("id")), "kavach.agent_id": _text(agent.get("id")),
        "kavach.rule.id": _text(rule.get("id")), "kavach.rule.level": level,
        "kavach.rule.description": _text(rule.get("description")),
        "kavach.rule.groups": _strings(rule.get("groups")) or None,
        "threat.technique.id": _strings(mitre.get("id")) or None, "threat.tactic.id": tactics or None,
        "user.name": name or None, "user.domain": domain or None,
        "source.ip": _first(data.get("srcip"), win.get("ipAddress"), win.get("sourceIp")),
        "destination.ip": _first(data.get("dstip"), win.get("destinationIp")),
        "process.executable": image, "process.name": _basename(image),
        "process.command_line": _first(win.get("commandLine"), _argv(_dict(audit.get("execve")))),
        "process.pid": int(pid) if pid and pid.isdigit() else None,
        "process.parent.executable": parent, "process.parent.name": _basename(parent),
        "file.path": _first(fim.get("path"), _dict(audit.get("file")).get("name"), win.get("targetFilename")),
        "file.hash.sha256": _first(fim.get("sha256_after"), hashes.get("sha256")),
        "file.hash.sha1": _first(fim.get("sha1_after"), hashes.get("sha1")),
        "file.hash.md5": _first(fim.get("md5_after"), hashes.get("md5")),
    }
