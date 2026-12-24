"""Agent collectors: log file tailing, journald, file integrity monitoring, host inventory.

Each collector is a blocking ``poll()`` that returns spool records:
``{"raw": line, "ctx": {...}}`` for log lines or ``{"event": {...}}`` for
structured events. The agent runtime calls them from worker threads.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import platform
import socket
import stat
import subprocess
import time
from typing import Any, Dict, List, Optional

from .. import __version__
from ..schema import iso_ts
from .spool import Spool

Record = Dict[str, Any]
MAX_LINE = 64 * 1024
MAX_READ_PER_POLL = 8 * 1024 * 1024
FIM_MAX_HASH_BYTES = 256 * 1024 * 1024


def lifecycle_event(action: str, **extra: Any) -> Record:
    ev = {"@timestamp": iso_ts(), "event": {"module": "defsiem", "dataset": "defsiem.agent", "action": action,
                                            "kind": "event", "category": "process",
                                            "original": f"DefSIEM agent {action.replace('_', ' ')}"}}
    ev.update(extra)
    return {"event": ev}


class FileTail:
    """Follows a file (or glob) across rotation; detects truncation."""

    def __init__(self, spool: Spool, pattern: str, fmt: str = "auto", dataset: str = "") -> None:
        self.spool = spool
        self.pattern = pattern
        self.fmt = fmt
        self.dataset = dataset or "logfile"
        self._partial: Dict[str, bytes] = {}
        self._new_files_from_start = False  # files present at first start are read from the end

    def _ctx(self, path: str) -> Dict[str, Any]:
        return {"format": self.fmt, "dataset": self.dataset, "log": {"file": {"path": path}}}

    def poll(self) -> List[Record]:
        out: List[Record] = []
        paths = sorted(glob.glob(self.pattern)) if any(c in self.pattern for c in "*?[") else [self.pattern]
        for path in paths:
            out.extend(self._poll_one(path))
        self._new_files_from_start = True
        return out

    def _poll_one(self, path: str) -> List[Record]:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            return []
        if not stat.S_ISREG(st.st_mode):
            return []
        prev = self.spool.get_offset(path)
        records: List[Record] = []
        if prev is None:
            # First sight: an existing file starts at its end (no historical flood) unless it appeared later.
            offset = 0 if self._new_files_from_start else st.st_size
        else:
            inode, offset = prev
            if inode != st.st_ino:
                offset = 0  # rotated: new file
                self._partial.pop(path, None)
            elif st.st_size < offset:
                records.append(lifecycle_event("log_truncated", file={"path": path, "size": st.st_size,
                                                                     "previous": {"size": offset}}))
                offset = 0
                self._partial.pop(path, None)
        if st.st_size > offset:
            with open(path, "rb") as fh:
                fh.seek(offset)
                data = fh.read(MAX_READ_PER_POLL)
                offset = fh.tell()
            buf = self._partial.pop(path, b"") + data
            *lines, rest = buf.split(b"\n")
            if len(rest) > MAX_LINE:  # pathological line without newline: emit what we have
                lines.append(rest)
                rest = b""
            if rest:
                self._partial[path] = rest
            ctx = self._ctx(path)
            for line in lines:
                text = line[:MAX_LINE].decode("utf-8", "replace").rstrip("\r")
                if text.strip():
                    records.append({"raw": text, "ctx": ctx})
        self.spool.set_offset(path, st.st_ino, offset)
        return records


class Journald:
    """Reads the systemd journal via ``journalctl -o json`` with a persisted cursor."""

    def __init__(self, spool: Spool, units: Optional[List[str]] = None) -> None:
        self.spool = spool
        self.units = units or []

    def poll(self) -> List[Record]:
        cmd = ["journalctl", "--no-pager", "-o", "json", "-n", "5000"]
        cursor = self.spool.kv_get("journald.cursor")
        cmd += ["--after-cursor", cursor] if cursor else ["--since", "now"]
        for unit in self.units:
            cmd += ["-u", unit]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return []
        out: List[Record] = []
        last = None
        for line in proc.stdout.splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            cursor_value = entry.get("__CURSOR")
            if isinstance(cursor_value, str) and cursor_value:
                last = cursor_value
            msg = entry.get("MESSAGE")
            if isinstance(msg, list):  # binary payloads arrive as byte arrays
                try:
                    if not all(isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255 for b in msg):
                        raise ValueError("not bytes")
                    msg = bytes(msg).decode("utf-8", "replace")
                except (TypeError, ValueError):
                    msg = str(msg)
            elif msg is not None and not isinstance(msg, str):
                msg = str(msg)
            if not msg:
                continue
            raw_ts = entry.get("__REALTIME_TIMESTAMP")
            try:
                ts = time.gmtime(int(raw_ts) / 1e6) if raw_ts else time.gmtime()
            except (TypeError, ValueError, OverflowError, OSError):
                ts = time.gmtime()
            prog = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "journal"
            pid = entry.get("_PID") or entry.get("SYSLOG_PID")
            host = entry.get("_HOSTNAME") or socket.gethostname()
            raw = f"{time.strftime('%b %d %H:%M:%S', ts)} {host} {prog}{f'[{pid}]' if pid else ''}: {msg}"
            out.append({"raw": raw, "ctx": {"format": "syslog", "dataset": "journald",
                                            "log": {"journald": {"unit": entry.get("_SYSTEMD_UNIT")}}}})
        if last:
            self.spool.kv_set("journald.cursor", last)
        elif cursor is None:
            # establish a cursor so we don't re-read "now" windows
            try:
                probe = subprocess.run(["journalctl", "--no-pager", "-o", "json", "-n", "1"], capture_output=True,
                                       text=True, timeout=30, check=False)
            except (OSError, subprocess.TimeoutExpired):
                return out
            for line in probe.stdout.splitlines()[-1:]:
                try:
                    entry = json.loads(line)
                    if isinstance(entry, dict) and isinstance(entry.get("__CURSOR"), str):
                        self.spool.kv_set("journald.cursor", entry["__CURSOR"])
                except (ValueError, KeyError):
                    pass
        return out


def _file_meta(path: str, st: os.stat_result) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode)), "uid": st.st_uid,
                            "gid": st.st_gid, "mtime": int(st.st_mtime), "inode": st.st_ino}
    if st.st_size <= FIM_MAX_HASH_BYTES:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            meta["sha256"] = h.hexdigest()
        except OSError:
            meta["sha256"] = None
    return meta


class FileIntegrity:
    """Periodic hash/attribute baseline comparison of configured files and directories."""

    def __init__(self, spool: Spool, paths: List[str], hostname: str) -> None:
        self.spool = spool
        self.paths = paths
        self.hostname = hostname

    def _scan(self) -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}
        for base in self.paths:
            targets = [base]
            if os.path.isdir(base):
                targets = [os.path.join(r, n) for r, _d, names in os.walk(base) for n in names]
            for path in targets:
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    found[path] = _file_meta(path, st)
        return found

    def _event(self, action: str, path: str, cur: Optional[Dict], prev: Optional[Dict]) -> Record:
        f: Dict[str, Any] = {"path": path, "name": os.path.basename(path), "directory": os.path.dirname(path)}
        src = cur or prev or {}
        f.update({k: src.get(k) for k in ("size", "mode", "uid", "gid", "mtime", "inode")})
        if src.get("sha256"):
            f["hash"] = {"sha256": src["sha256"]}
        if prev and cur:
            f["previous"] = {k: prev.get(k) for k in ("size", "mode", "uid", "gid", "sha256")}
            f["changed"] = sorted(k for k in ("sha256", "size", "mode", "uid", "gid") if prev.get(k) != cur.get(k))
        return {"event": {"@timestamp": iso_ts(), "event": {
            "module": "fim", "dataset": "fim", "kind": "event", "category": "file", "action": action,
            "original": f"FIM: {path} {action}"}, "file": f, "host": {"hostname": self.hostname}}}

    def poll(self) -> List[Record]:
        baseline = self.spool.fim_baseline()
        current = self._scan()
        first = self.spool.kv_get("fim.initialised") is None
        out: List[Record] = []
        if not first:
            for path, cur in current.items():
                prev = baseline.get(path)
                if prev is None:
                    out.append(self._event("created", path, cur, None))
                elif prev.get("sha256") != cur.get("sha256") or prev.get("size") != cur.get("size"):
                    out.append(self._event("modified", path, cur, prev))
                elif any(prev.get(k) != cur.get(k) for k in ("mode", "uid", "gid")):
                    out.append(self._event("attributes_changed", path, cur, prev))
            for path in set(baseline) - set(current):
                out.append(self._event("deleted", path, None, baseline[path]))
        self.spool.fim_replace(current)
        self.spool.kv_set("fim.initialised", "1")
        return out


def _os_release() -> Dict[str, str]:
    info: Dict[str, str] = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as fh:
            for line in fh:
                k, sep, v = line.strip().partition("=")
                if sep:
                    info[k] = v.strip('"')
    except OSError:
        pass
    return info


def _ips() -> List[str]:
    ips = set()
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(res[4][0])
    except OSError:
        pass
    return sorted(i for i in ips if not i.startswith("127.") and i != "::1")


def _total_memory() -> int:
    if os.name == "nt":
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        st = MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(st)
        return int(st.ullTotalPhys) if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)) else 0
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            return int(fh.readline().split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return 0


def inventory_event(name: str) -> Record:
    osr = _os_release()
    mem = _total_memory()
    ips = _ips()
    return {"event": {"@timestamp": iso_ts(), "event": {
        "module": "inventory", "dataset": "inventory.host", "kind": "state", "category": "host",
        "action": "snapshot", "original": f"inventory snapshot of {name}"},
        "host": {"hostname": socket.gethostname(), "ip": ips[0] if ips else None, "ips": ips,
                 "architecture": platform.machine(), "cpu": {"count": os.cpu_count()}, "memory": {"total": mem},
                 "os": {"name": osr.get("NAME", platform.system()),
                        "version": osr.get("VERSION_ID", platform.version() if os.name == "nt" else ""),
                        "full": osr.get("PRETTY_NAME", platform.platform()), "kernel": platform.release()}},
        "agent": {"version": __version__, "name": name}}}
