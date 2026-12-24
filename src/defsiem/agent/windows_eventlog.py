"""Windows Event Log collector (wevtapi via ctypes - no third-party dependency).

Each configured channel is read forward from a persisted ``EventRecordID``
bookmark with an XPath query (``*[System[EventRecordID > N]]``), rendered to
XML and spooled *before* the bookmark advances - an agent crash can repeat
events but never lose them. Unknown or inaccessible channels are reported
once and skipped (e.g. Sysmon not installed).
"""
from __future__ import annotations

import ctypes
import logging
import re
import sys
from typing import Any, Dict, Iterable, List, Optional

from .spool import Spool

log = logging.getLogger("defsiem.agent.winevt")

EvtQueryChannelPath = 0x1
EvtQueryForwardDirection = 0x100
EvtQueryReverseDirection = 0x200
EvtQueryTolerateQueryErrors = 0x1000
EvtRenderEventXml = 1
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_ACCESS_DENIED = 5
ERROR_EVT_CHANNEL_NOT_FOUND = 15007
ERROR_TIMEOUT = 1460

_RID = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")


class _Api:
    """Thin, typed binding of the wevtapi functions we use."""

    def __init__(self) -> None:
        from ctypes import wintypes
        self.wintypes = wintypes
        dll = ctypes.WinDLL("wevtapi.dll", use_last_error=True)
        h = ctypes.c_void_p
        self.EvtQuery = dll.EvtQuery
        self.EvtQuery.argtypes = [h, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        self.EvtQuery.restype = h
        self.EvtNext = dll.EvtNext
        self.EvtNext.argtypes = [h, wintypes.DWORD, ctypes.POINTER(h), wintypes.DWORD, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD)]
        self.EvtNext.restype = wintypes.BOOL
        self.EvtRender = dll.EvtRender
        self.EvtRender.argtypes = [h, h, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                   ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
        self.EvtRender.restype = wintypes.BOOL
        self.EvtClose = dll.EvtClose
        self.EvtClose.argtypes = [h]
        self.EvtClose.restype = wintypes.BOOL

    def render_xml(self, event) -> str:
        wt = self.wintypes
        used, count = wt.DWORD(0), wt.DWORD(0)
        if not self.EvtRender(None, event, EvtRenderEventXml, 0, None, ctypes.byref(used), ctypes.byref(count)):
            err = ctypes.get_last_error()
            if err != ERROR_INSUFFICIENT_BUFFER:
                raise OSError(err, f"EvtRender failed ({err})")
        buf = ctypes.create_string_buffer(used.value)
        if not self.EvtRender(None, event, EvtRenderEventXml, used.value, buf, ctypes.byref(used), ctypes.byref(count)):
            err = ctypes.get_last_error()
            raise OSError(err, f"EvtRender failed ({err})")
        return buf.raw[:used.value].decode("utf-16-le").rstrip("\x00")

    def query(self, channel: str, xpath: str, flags: int) -> Iterable[str]:
        """Yield rendered XML for every event matched by ``xpath`` on ``channel``."""
        wt = self.wintypes
        rs = self.EvtQuery(None, channel, xpath, EvtQueryChannelPath | EvtQueryTolerateQueryErrors | flags)
        if not rs:
            err = ctypes.get_last_error()
            raise OSError(err, f"EvtQuery({channel}) failed ({err})")
        try:
            handles = (ctypes.c_void_p * 64)()
            while True:
                returned = wt.DWORD(0)
                if not self.EvtNext(rs, 64, handles, 1000, 0, ctypes.byref(returned)):
                    err = ctypes.get_last_error()
                    if err in (ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT):
                        return
                    raise OSError(err, f"EvtNext({channel}) failed ({err})")
                n, i = returned.value, 0
                try:
                    while i < n:
                        xml = self.render_xml(handles[i])
                        self.EvtClose(handles[i])
                        i += 1
                        yield xml
                finally:
                    # consumer stopped early or rendering failed: release the rest of the batch
                    for j in range(i, n):
                        self.EvtClose(handles[j])
        finally:
            self.EvtClose(rs)


def _xpath(after: int, event_ids: Optional[List[int]]) -> str:
    cond = f"EventRecordID>{int(after)}"
    if event_ids:
        cond = "(" + " or ".join(f"EventID={int(e)}" for e in event_ids) + ") and " + cond
    return f"*[System[{cond}]]"


def _dataset(channel: str) -> str:
    return "windows." + re.sub(r"[^a-z0-9]+", "_", channel.lower()).strip("_")


class EventLogChannel:
    def __init__(self, spool: Spool, name: str, event_ids: Optional[List[int]] = None, start: str = "end",
                 max_per_poll: int = 5000, api: Any = None) -> None:
        self.spool = spool
        self.name = name
        self.event_ids = [int(e) for e in (event_ids or [])]
        self.start = start
        self.max_per_poll = max_per_poll
        self.api = api
        self.disabled_reason: Optional[str] = None
        self._key = f"winevt.{name}.record_id"

    def _latest(self) -> int:
        gen = iter(self.api.query(self.name, "*", EvtQueryReverseDirection))
        try:
            xml = next(gen, None)
        finally:
            close = getattr(gen, "close", None)
            if close:
                close()
        m = _RID.search(xml or "")
        return int(m.group(1)) if m else 0

    def poll(self) -> int:
        """Spool new events, then advance the bookmark. Returns the number spooled."""
        if self.disabled_reason:
            return 0
        try:
            stored = self.spool.kv_get(self._key)
            if stored is None:
                last = self._latest() if self.start == "end" else 0
                self.spool.kv_set(self._key, str(last))
                log.info("event log %s: starting after record %d", self.name, last)
                if self.start == "end":
                    return 0
            else:
                last = int(stored)
            batch: List[Dict[str, Any]] = []
            newest = last
            ctx = {"format": "windows_xml", "dataset": _dataset(self.name),
                   "log": {"windows": {"channel": self.name}}}
            gen = iter(self.api.query(self.name, _xpath(last, self.event_ids), EvtQueryForwardDirection))
            try:
                for xml in gen:
                    m = _RID.search(xml)
                    if not m:
                        log.warning("event log %s: skipping event without EventRecordID", self.name)
                        continue
                    newest = max(newest, int(m.group(1)))
                    batch.append({"raw": xml, "ctx": ctx})
                    if len(batch) >= self.max_per_poll:
                        break
            finally:
                close = getattr(gen, "close", None)
                if close:
                    close()
            if batch:
                self.spool.push(batch)
                self.spool.kv_set(self._key, str(newest))
            elif last and self._latest() < last:
                # channel was recreated/reset: start over from its beginning
                log.warning("event log %s: record ids went backwards; resetting bookmark", self.name)
                self.spool.kv_set(self._key, "0")
            return len(batch)
        except OSError as exc:
            code = exc.errno if isinstance(exc.errno, int) else (exc.args[0] if exc.args else 0)
            if code == ERROR_EVT_CHANNEL_NOT_FOUND:
                self.disabled_reason = "channel not found"
            elif code == ERROR_ACCESS_DENIED:
                self.disabled_reason = "access denied (run as a member of 'Event Log Readers')"
            else:
                log.warning("event log %s: %s (will retry)", self.name, exc)
                return 0
            log.warning("event log %s disabled: %s", self.name, self.disabled_reason)
            return 0


class WindowsEventLog:
    """Polls every configured channel."""

    def __init__(self, spool: Spool, channels: List[Dict[str, Any]], start: str = "end", api: Any = None) -> None:
        if api is None:
            if sys.platform != "win32":
                raise RuntimeError("the Windows Event Log collector only runs on Windows")
            api = _Api()
        self.channels = [EventLogChannel(spool, c["name"] if isinstance(c, dict) else str(c),
                                         c.get("event_ids") if isinstance(c, dict) else None,
                                         (c.get("start") if isinstance(c, dict) else None) or start, api=api)
                         for c in channels]

    def poll(self) -> int:
        return sum(ch.poll() for ch in self.channels)
