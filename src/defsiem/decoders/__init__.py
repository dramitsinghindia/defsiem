"""Decoder pipeline: raw line + context -> normalised DefSIEM event.

Order: Windows event XML -> JSON lines -> web access log -> syslog header -> program decoder
(Kavach EDR, sshd, sudo, accounts, netfilter...) -> generic key=value (firewalls, appliances).
Pre-structured agent events (FIM, inventory) pass through untouched.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from urllib.parse import unquote_plus
from typing import Any, Dict, Optional

from ..schema import Event, iso_ts, new_id, parse_ts, set_field
from . import kavach, linux, syslog, windows

_WEB = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+) (?P<proto>[^"]+)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
_KV = re.compile(r'(?P<k>[A-Za-z_][\w.-]*)=(?P<v>"[^"]*"|\S+)')

_KV_MAP = {
    "src": "source.ip", "srcip": "source.ip", "src_ip": "source.ip",
    "dst": "destination.ip", "dstip": "destination.ip", "dst_ip": "destination.ip",
    "spt": "source.port", "srcport": "source.port", "src_port": "source.port",
    "dpt": "destination.port", "dstport": "destination.port", "dst_port": "destination.port",
    "user": "user.name", "usrname": "user.name", "action": "event.action", "proto": "network.transport",
}


def _apply(ev: Event, fields: Dict[str, Any]) -> None:
    for key, val in fields.items():
        if val is not None and val != "":
            set_field(ev, key, val)


def _web(line: str, ev: Event) -> bool:
    m = _WEB.match(line)
    if not m:
        return False
    try:
        ts = _dt.datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
        ev["@timestamp"] = iso_ts(ts)
    except ValueError:
        pass
    status = int(m["status"])
    path, _, query = m["url"].partition("?")
    _apply(ev, {
        "event.module": "web", "event.dataset": "web.access", "event.category": "web",
        "event.action": "request", "event.outcome": "success" if status < 400 else "failure",
        "source.ip": m["ip"], "user.name": None if m["user"] == "-" else m["user"],
        "http.request.method": m["method"], "http.response.status_code": status,
        "http.response.bytes": None if m["bytes"] == "-" else int(m["bytes"]),
        "url.original": m["url"], "url.path": path, "url.query": query or None,
        "url.decoded": unquote_plus(unquote_plus(m["url"])),
        "http.request.referrer": None if m["ref"] in (None, "-") else m["ref"],
        "user_agent.original": m["ua"],
    })
    return True


def _kv(message: str, ev: Event) -> bool:
    pairs = {m["k"]: m["v"].strip('"') for m in _KV.finditer(message)}
    if len(pairs) < 3:
        return False
    set_field(ev, "kv", pairs)
    for key, path in _KV_MAP.items():
        if key in pairs:
            val: Any = pairs[key]
            if path.endswith(".port") and str(val).isdigit():
                val = int(val)
            set_field(ev, path, val)
    ev["event"].setdefault("category", "network")
    if ev["event"].get("module") in (None, "syslog"):
        ev["event"]["module"] = "appliance"
    return True


def decode(raw: str, context: Optional[Dict[str, Any]] = None) -> Event:
    """Decode one raw record. ``context`` may carry agent/host/source metadata."""
    ctx = context or {}
    line = raw.rstrip("\r\n")
    ev: Event = {
        "@timestamp": iso_ts(),
        "event": {"id": new_id(), "kind": "event", "module": "generic",
                  "dataset": ctx.get("dataset") or "generic", "original": line},
    }
    for key in ("agent", "host", "log", "observer"):
        if key in ctx and isinstance(ctx[key], dict):
            ev[key] = dict(ctx[key])
    fmt = ctx.get("format", "auto")

    if fmt == "windows_xml" or (fmt == "auto" and line.startswith("<Event")):
        if windows.decode(line, ev):
            return ev

    if fmt == "json" or (fmt == "auto" and line.startswith("{")):
        try:
            data = json.loads(line)
        except ValueError:
            data = None
        if isinstance(data, dict):
            for key, val in data.items():
                if key in ("event", "@timestamp"):
                    continue
                set_field(ev, key, val)
            if isinstance(data.get("event"), dict):
                ev["event"].update({k: v for k, v in data["event"].items() if k != "original"})
            ev["event"]["module"] = ev["event"].get("module") if ev["event"].get("module") not in (None, "", "generic") else "json"
            raw_ts = data.get("@timestamp")
            if isinstance(raw_ts, str) and parse_ts(raw_ts):
                ev["@timestamp"] = raw_ts
            return ev

    if fmt in ("auto", "web") and _web(line, ev):
        return ev

    hdr = syslog.parse(line) if fmt in ("auto", "syslog") else None
    message = line
    program = None
    if hdr:
        ev["@timestamp"] = hdr["timestamp"]
        message = hdr["message"]
        program = hdr["program"]
        ev["event"]["module"] = "syslog"
        _apply(ev, {"host.hostname": hdr["host"], "process.name": program, "process.pid": hdr["pid"]})
        if hdr["syslog"]:
            set_field(ev, "log.syslog", hdr["syslog"])
    ev["message"] = message

    fields = (kavach.decode(program, message) if hdr else None) or linux.decode(program, message)
    if fields:
        _apply(ev, fields)
        return ev
    _kv(message, ev)
    return ev
