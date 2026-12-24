"""Normalised event model shared by decoders, the engine and outputs.

Events are plain nested dicts using ECS-style dotted field names
(``source.ip``, ``user.name``, ``event.action``). Helper functions read and
write dotted paths so rules can address any field.
"""
from __future__ import annotations

import copy
import datetime as _dt
import uuid
from typing import Any, Dict, Iterable, Optional

Event = Dict[str, Any]

_MISSING = object()

SEVERITY_BANDS = (
    (13, "critical"),
    (10, "high"),
    (7, "medium"),
    (4, "low"),
    (0, "info"),
)


def utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def iso_ts(ts: Optional[_dt.datetime] = None) -> str:
    """RFC 3339 timestamp with milliseconds and numeric offset.

    Format ``2026-12-24T05:00:00.123+0000`` is what the Fluent Bit parser and
    the OpenSearch index template expect (``yyyy-MM-dd'T'HH:mm:ss.SSSZ``).
    """
    ts = ts or utcnow()
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=_dt.timezone.utc)
    ts = ts.astimezone(_dt.timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}+0000"


def parse_ts(value: Any) -> Optional[_dt.datetime]:
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    if len(text) > 5 and text[-5] in "+-" and text[-3] != ":":
        text = text[:-2] + ":" + text[-2:]
    try:
        ts = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=_dt.timezone.utc)


def secure_dir(path) -> None:
    """Create ``path`` and restrict it to the owner when we own it.

    Mount points (Kubernetes volumes, NFS) belong to someone else; their
    access is governed by the volume's ownership (e.g. fsGroup), so a
    failing chmod there is expected and not an error.
    """
    import os
    os.makedirs(path, exist_ok=True)
    owned = not hasattr(os, "geteuid") or os.stat(path).st_uid == os.geteuid()
    if owned:
        try:
            os.chmod(path, 0o700)
        except (PermissionError, NotImplementedError):
            pass


def new_id() -> str:
    return uuid.uuid4().hex


def get_field(event: Event, path: str, default: Any = None) -> Any:
    """Read a dotted path; a flat key containing dots wins over nesting."""
    if path in event:
        return event[path]
    cur: Any = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def has_field(event: Event, path: str) -> bool:
    return get_field(event, path, _MISSING) is not _MISSING


def set_field(event: Event, path: str, value: Any) -> None:
    parts = path.split(".")
    cur = event
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


def merge(base: Event, extra: Event) -> Event:
    """Deep-merge ``extra`` into a copy of ``base``."""
    out = copy.deepcopy(base)
    stack = [(out, extra)]
    while stack:
        dst, src = stack.pop()
        for key, val in src.items():
            if isinstance(val, dict) and isinstance(dst.get(key), dict):
                stack.append((dst[key], val))
            else:
                dst[key] = copy.deepcopy(val)
    return out


def severity_for_level(level: int) -> str:
    for floor, name in SEVERITY_BANDS:
        if level >= floor:
            return name
    return "info"


def new_event(original: str, module: str = "generic", dataset: Optional[str] = None,
              **fields: Any) -> Event:
    ev: Event = {
        "@timestamp": iso_ts(),
        "event": {
            "id": new_id(),
            "kind": "event",
            "module": module,
            "dataset": dataset or module,
            "original": original,
        },
    }
    for key, val in fields.items():
        if val is not None:
            set_field(ev, key.replace("__", "."), val)
    return ev


def flatten(event: Event, prefix: str = "") -> Iterable[tuple]:
    for key, val in event.items():
        path = f"{prefix}{key}"
        if isinstance(val, dict):
            yield from flatten(val, path + ".")
        else:
            yield path, val
