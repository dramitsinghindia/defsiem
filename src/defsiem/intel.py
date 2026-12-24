"""Offline threat-intelligence store (IOCs) used by the ``ioc`` rule operator.

Indicators are loaded from CSV files (``type,value[,source,description,expires]``)
in the intel directory. They arrive in closed networks through signed
offline bundles (see :mod:`defsiem.airgap`).
"""
from __future__ import annotations

import csv
import datetime as _dt
import ipaddress
import logging
import os
import threading
from typing import Dict, List, Optional, Tuple

log = logging.getLogger("defsiem.intel")

TYPES = ("ip", "domain", "hash", "url")


class IntelStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._exact: Dict[str, Dict[str, dict]] = {t: {} for t in TYPES}
        self._nets: List[Tuple[ipaddress._BaseNetwork, dict]] = []

    def clear(self) -> None:
        with self._lock:
            self._exact = {t: {} for t in TYPES}
            self._nets = []

    def add(self, ioc_type: str, value: str, source: str = "", description: str = "",
            expires: str = "") -> None:
        ioc_type = ioc_type.strip().lower()
        value = value.strip()
        if ioc_type not in TYPES or not value:
            raise ValueError(f"unsupported indicator {ioc_type!r}:{value!r}")
        if expires:
            try:
                if _dt.date.fromisoformat(expires[:10]) < _dt.date.today():
                    return
            except ValueError:
                pass
        meta = {"type": ioc_type, "value": value, "source": source, "description": description}
        with self._lock:
            if ioc_type == "ip" and "/" in value:
                self._nets.append((ipaddress.ip_network(value, strict=False), meta))
            else:
                key = value.lower() if ioc_type in ("domain", "hash") else value
                self._exact[ioc_type][key] = meta

    def load_dir(self, path: str) -> int:
        self.clear()
        count = 0
        if not os.path.isdir(path):
            return 0
        files = sorted(os.path.join(root, n) for root, _d, names in os.walk(path) for n in names
                       if n.endswith(".csv"))
        for full in files:
            name = os.path.relpath(full, path)
            with open(full, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    try:
                        self.add(row.get("type", ""), row.get("value", ""), row.get("source", "") or name,
                                 row.get("description", ""), row.get("expires", ""))
                        count += 1
                    except ValueError as exc:
                        log.warning("intel %s: skipped row: %s", name, exc)
        log.info("loaded %d indicators from %s", count, path)
        return count

    def lookup(self, ioc_type: str, value) -> Optional[dict]:
        if value is None:
            return None
        text = str(value).strip()
        with self._lock:
            if ioc_type == "ip":
                hit = self._exact["ip"].get(text)
                if hit or not self._nets:
                    return hit
                try:
                    addr = ipaddress.ip_address(text)
                except ValueError:
                    return None
                for net, meta in self._nets:
                    if addr.version == net.version and addr in net:
                        return meta
                return None
            if ioc_type == "domain":
                labels = text.lower().rstrip(".").split(".")
                for i in range(len(labels) - 1):
                    hit = self._exact["domain"].get(".".join(labels[i:]))
                    if hit:
                        return hit
                return None
            if ioc_type == "hash":
                return self._exact["hash"].get(text.lower())
            if ioc_type == "url":
                return self._exact["url"].get(text)
        return None

    def stats(self) -> Dict[str, int]:
        with self._lock:
            out = {t: len(v) for t, v in self._exact.items()}
            out["ip"] += len(self._nets)
            return out
