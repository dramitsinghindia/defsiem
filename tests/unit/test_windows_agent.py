"""Agent-side Windows Event Log collection.

Portable tests drive EventLogChannel with a fake wevtapi; the tests marked
``windows`` use the real Event Log API and only run on Windows (CI).
"""
import os
import re
import subprocess
import sys
import time
import uuid

import pytest

from defsiem.agent.spool import Spool
from defsiem.agent.windows_eventlog import (ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, EventLogChannel,
                                            EvtQueryReverseDirection, WindowsEventLog, _xpath)
from defsiem.decoders import decode
from defsiem.schema import get_field

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="requires the Windows Event Log API")


def xml(rid, eid=4625, channel="Security"):
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{eid}</EventID>"
            f"<TimeCreated SystemTime='2026-12-24T07:00:01.0000000Z'/><EventRecordID>{rid}</EventRecordID>"
            f"<Channel>{channel}</Channel><Computer>WS01</Computer></System><EventData>"
            f"<Data Name='TargetUserName'>u{rid}</Data><Data Name='IpAddress'>10.0.0.9</Data></EventData></Event>")


class FakeApi:
    """Implements the query() contract: XPath subset 'EventRecordID>N' and EventID filters."""

    def __init__(self, records=None, error=None):
        self.records = records or {}
        self.error = error
        self.queries = []

    def query(self, channel, xpath, flags):
        self.queries.append((channel, xpath, flags))
        if self.error:
            raise OSError(self.error, "fake")
        rows = list(self.records.get(channel, []))
        if flags & EvtQueryReverseDirection:
            rows = rows[::-1]
        m = re.search(r"EventRecordID>(\d+)", xpath)
        after = int(m.group(1)) if m else -1
        ids = {int(x) for x in re.findall(r"EventID=(\d+)", xpath)}
        for rid, eid in rows:
            if rid > after and (not ids or eid in ids):
                yield xml(rid, eid, channel)


def test_xpath_builder():
    assert _xpath(5, None) == "*[System[EventRecordID>5]]"
    assert _xpath(0, [4624, 4625]) == "*[System[(EventID=4624 or EventID=4625) and EventRecordID>0]]"


def test_starts_at_end_then_streams_new_events_with_bookmark(tmp_path):
    spool = Spool(str(tmp_path / "s.db"))
    api = FakeApi({"Security": [(1, 4625), (2, 4625), (3, 4624)]})
    ch = EventLogChannel(spool, "Security", api=api)
    assert ch.poll() == 0                     # first run: bookmark at newest record, no backfill
    assert spool.kv_get("winevt.Security.record_id") == "3"
    api.records["Security"] += [(4, 4625), (5, 4625)]
    assert ch.poll() == 2
    rows = [r for _, r in spool.peek(10)]
    assert [get_field(decode(r["raw"], r["ctx"]), "winlog.record_id") for r in rows] == ["4", "5"]
    assert rows[0]["ctx"] == {"format": "windows_xml", "dataset": "windows.security",
                              "log": {"windows": {"channel": "Security"}}}
    assert spool.kv_get("winevt.Security.record_id") == "5"
    assert ch.poll() == 0                     # nothing new, nothing duplicated


def test_backfill_and_event_id_filter(tmp_path):
    spool = Spool(str(tmp_path / "s.db"))
    api = FakeApi({"Microsoft-Windows-PowerShell/Operational": [(1, 4103), (2, 4104), (3, 4104)]})
    ch = EventLogChannel(spool, "Microsoft-Windows-PowerShell/Operational", event_ids=[4104], start="beginning", api=api)
    assert ch.poll() == 2                     # backfill starts on the first poll
    assert ch.poll() == 0
    assert all("<EventID>4104</EventID>" in r["raw"] for _, r in spool.peek(10))


def test_max_per_poll_and_resume(tmp_path):
    spool = Spool(str(tmp_path / "s.db"))
    api = FakeApi({"System": [(i, 7045) for i in range(1, 11)]})
    ch = EventLogChannel(spool, "System", start="beginning", max_per_poll=4, api=api)
    assert [ch.poll() for _ in range(4)] == [4, 4, 2, 0]
    assert spool.depth() == 10


def test_missing_channel_and_access_denied_are_disabled_not_fatal(tmp_path):
    spool = Spool(str(tmp_path / "s.db"))
    nf = EventLogChannel(spool, "Microsoft-Windows-Sysmon/Operational", api=FakeApi(error=ERROR_EVT_CHANNEL_NOT_FOUND))
    assert nf.poll() == 0 and nf.disabled_reason == "channel not found"
    ad = EventLogChannel(spool, "Security", api=FakeApi(error=ERROR_ACCESS_DENIED))
    assert ad.poll() == 0 and "Event Log Readers" in ad.disabled_reason
    other = EventLogChannel(spool, "System", api=FakeApi(error=31))
    assert other.poll() == 0 and other.disabled_reason is None   # transient errors are retried


def test_bookmark_reset_when_log_recreated(tmp_path):
    spool = Spool(str(tmp_path / "s.db"))
    api = FakeApi({"Application": [(100, 1)]})
    ch = EventLogChannel(spool, "Application", api=api)
    ch.poll()
    api.records["Application"] = [(1, 1)]     # log recreated, ids restart
    ch.poll()
    assert spool.kv_get("winevt.Application.record_id") == "0"
    assert ch.poll() == 1


def test_collector_refuses_non_windows_without_api(tmp_path):
    if sys.platform == "win32":
        pytest.skip("real API available")
    with pytest.raises(RuntimeError):
        WindowsEventLog(Spool(str(tmp_path / "s.db")), [{"name": "Security"}])


@windows_only
def test_real_event_log_roundtrip(tmp_path):
    """Write an event with eventcreate and read it back through wevtapi."""
    spool = Spool(str(tmp_path / "s.db"))
    col = WindowsEventLog(spool, [{"name": "Application"}], start="end")
    col.poll()                                # establish bookmark
    marker = "defsiem-" + uuid.uuid4().hex[:12]
    proc = subprocess.run(["eventcreate", "/T", "INFORMATION", "/ID", "999", "/L", "APPLICATION",
                           "/SO", "DefSIEMTest", "/D", marker],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        detail = (proc.stdout + proc.stderr).strip()
        if "access is denied" in detail.lower() and not os.environ.get("DEFSIEM_REQUIRE_EVENTLOG"):
            pytest.skip(f"eventcreate requires an elevated session: {detail}")
        pytest.fail(f"eventcreate failed ({proc.returncode}): {detail}")
    found = None
    for _ in range(20):
        col.poll()
        for _, rec in spool.peek(1000):
            if marker in rec["raw"]:
                found = rec
        if found:
            break
        time.sleep(0.5)
    assert found, "event written by eventcreate was not read back"
    ev = decode(found["raw"], found["ctx"])
    assert get_field(ev, "winlog.event_id") == "999"
    assert get_field(ev, "winlog.provider_name") == "DefSIEMTest"
    assert marker in get_field(ev, "message")


@windows_only
def test_real_security_channel_readable():
    """CI runs elevated; the Security channel must open and render."""
    from defsiem.agent.windows_eventlog import _Api
    api = _Api()
    gen = api.query("Security", "*", EvtQueryReverseDirection)
    first = next(iter(gen), None)
    gen.close()
    assert first is None or "<EventRecordID>" in first
