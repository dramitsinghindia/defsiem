"""Syslog header parsing (RFC 5424, RFC 3164 and bare file lines such as /var/log/secure)."""
from __future__ import annotations

import datetime as _dt
import re
from typing import Any, Dict, Optional

from ..schema import iso_ts, utcnow

FACILITIES = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
              "authpriv", "ftp", "ntp", "security", "console", "solaris-cron", "local0", "local1",
              "local2", "local3", "local4", "local5", "local6", "local7"]
SEVERITIES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]

_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<pid>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[.*?\])+) ?(?P<msg>.*)$", re.S)
_RFC3164 = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) "
    r"(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$", re.S)
_ISO_PREFIX = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) "
    r"(?P<host>\S+) (?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$", re.S)


def _pri(value: Optional[str]) -> Dict[str, Any]:
    if value is None:
        return {}
    pri = int(value)
    fac, sev = pri >> 3, pri & 7
    return {"priority": pri,
            "facility": {"code": fac, "name": FACILITIES[fac] if fac < len(FACILITIES) else str(fac)},
            "severity": {"code": sev, "name": SEVERITIES[sev]}}


def _bsd_ts(text: str, now: Optional[_dt.datetime] = None) -> str:
    now = now or utcnow()
    try:
        parsed = _dt.datetime.strptime(f"{now.year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        # A corrupt timestamp must not drop the whole log record.
        return iso_ts(now)
    parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    if parsed - now > _dt.timedelta(days=1):  # December log read in January
        try:
            parsed = parsed.replace(year=now.year - 1)
        except ValueError:  # 29 Feb from a leap year in a non-leap year
            parsed = parsed.replace(year=now.year - 1, day=28)
    return iso_ts(parsed)


def _iso(text: str) -> str:
    from ..schema import parse_ts
    ts = parse_ts(text)
    return iso_ts(ts) if ts else iso_ts()


def parse(line: str) -> Optional[Dict[str, Any]]:
    """Return {timestamp, host, program, pid, message, log.syslog...} or None."""
    m = _RFC5424.match(line)
    if m:
        out = {
            "timestamp": _iso(m.group("ts")) if m.group("ts") != "-" else iso_ts(),
            "host": None if m.group("host") == "-" else m.group("host"),
            "program": None if m.group("app") == "-" else m.group("app"),
            "pid": int(m.group("pid")) if m.group("pid").isdigit() else None,
            "message": m.group("msg"),
            "syslog": _pri(m.group("pri")),
        }
        if m.group("msgid") != "-":
            out["syslog"]["msgid"] = m.group("msgid")
        return out
    for rx, conv in ((_RFC3164, _bsd_ts), (_ISO_PREFIX, _iso)):
        m = rx.match(line)
        if m:
            return {
                "timestamp": conv(m.group("ts")),
                "host": m.group("host"),
                "program": m.group("tag"),
                "pid": int(m.group("pid")) if m.group("pid") else None,
                "message": m.group("msg"),
                "syslog": _pri(m.group("pri")),
            }
    return None
