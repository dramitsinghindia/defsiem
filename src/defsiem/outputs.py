"""Alert/event outputs.

* :class:`JsonFileOutput` - NDJSON with size-based rotation. In Kubernetes the
  alerts file lives on an ``emptyDir`` shared with the Fluent Bit sidecar,
  which ships it to the OpenSearch DC cluster (CCR then replicates to DR).
* :class:`OpenSearchOutput` - direct bulk indexing for hosts without a sidecar.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from .schema import Event, parse_ts, utcnow

log = logging.getLogger("defsiem.outputs")


class JsonFileOutput:
    def __init__(self, path: str, max_bytes: int = 100 * 1024 * 1024, backups: int = 5) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.backups = backups
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._fh = open(path, "a", encoding="utf-8")

    def _rotate(self) -> None:
        self._fh.close()
        for i in range(self.backups - 1, 0, -1):
            src, dst = f"{self.path}.{i}", f"{self.path}.{i + 1}"
            if os.path.exists(src):
                os.replace(src, dst)
        if self.backups > 0:
            os.replace(self.path, f"{self.path}.1")
        else:
            os.remove(self.path)
        self._fh = open(self.path, "a", encoding="utf-8")

    def write(self, doc: Event) -> None:
        line = json.dumps(doc, separators=(",", ":"), default=str) + "\n"
        with self._lock:
            self._fh.write(line)
            self._fh.flush()
            if self.max_bytes and self._fh.tell() >= self.max_bytes:
                self._rotate()

    def close(self) -> None:
        with self._lock:
            self._fh.close()


def daily_index(prefix: str, doc: Event) -> str:
    ts = parse_ts(doc.get("@timestamp")) or utcnow()
    return f"{prefix}-{ts:%Y.%m.%d}"


class OpenSearchOutput:
    """Buffered bulk writer with bounded memory and exponential backoff."""

    def __init__(self, url: str, username: str, password: str, ca_cert: str = "",
                 batch_size: int = 500, flush_seconds: float = 2.0, max_buffer: int = 200000) -> None:
        import httpx
        self.url = url.rstrip("/")
        self._client = httpx.AsyncClient(auth=(username, password), verify=ca_cert or True, timeout=30.0)
        self.batch_size = batch_size
        self.flush_seconds = flush_seconds
        self._buf: Deque[Tuple[str, Event]] = deque(maxlen=max_buffer)
        self.dropped = 0
        self.sent = 0
        self._task: Optional[asyncio.Task] = None

    def enqueue(self, index: str, doc: Event) -> None:
        if len(self._buf) == self._buf.maxlen:
            self.dropped += 1
        self._buf.append((index, doc))

    async def _send(self, batch: List[Tuple[str, Event]]) -> None:
        lines = []
        for index, doc in batch:
            lines.append(json.dumps({"index": {"_index": index, "_id": doc.get("id") or doc.get("event", {}).get("id")}}))
            lines.append(json.dumps(doc, default=str))
        resp = await self._client.post(f"{self.url}/_bulk", content="\n".join(lines) + "\n",
                                       headers={"Content-Type": "application/x-ndjson"})
        resp.raise_for_status()
        body = resp.json()
        if body.get("errors"):
            failed = [i for i in body.get("items", []) if i.get("index", {}).get("status", 200) >= 300]
            retryable = [b for b, i in zip(batch, body.get("items", []))
                         if i.get("index", {}).get("status", 200) in (429, 502, 503, 504)]
            log.warning("bulk: %d item(s) rejected, %d retryable", len(failed), len(retryable))
            for item in reversed(retryable):
                self._buf.appendleft(item)
        self.sent += len(batch)

    async def run(self) -> None:
        backoff = 1.0
        while True:
            await asyncio.sleep(self.flush_seconds if not self._buf else 0.05)
            if not self._buf:
                continue
            batch = [self._buf.popleft() for _ in range(min(self.batch_size, len(self._buf)))]
            try:
                await self._send(batch)
                backoff = 1.0
            except Exception as exc:  # keep data, retry later
                for item in reversed(batch):
                    self._buf.appendleft(item)
                log.warning("OpenSearch bulk failed (%s); retrying in %.0fs", exc, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60.0)

    def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self.run())

    async def close(self) -> None:
        if self._task:
            self._task.cancel()
        await self._client.aclose()


class Outputs:
    """Fan-out of alerts and events to every configured output."""

    def __init__(self, cfg: Dict[str, Any], password: Optional[str] = None) -> None:
        fcfg = cfg.get("file", {})
        ocfg = cfg.get("opensearch", {})
        self.alerts_file = self.events_file = None
        if fcfg.get("enabled"):
            self.alerts_file = JsonFileOutput(fcfg["alerts_path"], fcfg.get("max_bytes", 0), fcfg.get("backups", 5))
            if fcfg.get("write_events"):
                self.events_file = JsonFileOutput(fcfg["events_path"], fcfg.get("max_bytes", 0),
                                                  fcfg.get("backups", 5))
        self.opensearch: Optional[OpenSearchOutput] = None
        self._os_cfg = ocfg
        if ocfg.get("enabled"):
            if not password:
                raise ValueError(f"OpenSearch output enabled but ${ocfg.get('password_env')} is not set")
            self.opensearch = OpenSearchOutput(ocfg["url"], ocfg["username"], password, ocfg.get("ca_cert", ""),
                                               ocfg.get("batch_size", 500), ocfg.get("flush_seconds", 2.0))

    def start(self) -> None:
        if self.opensearch:
            self.opensearch.start()

    def alert(self, alert: Event) -> None:
        if self.alerts_file:
            self.alerts_file.write(alert)
        if self.opensearch:
            self.opensearch.enqueue(daily_index(self._os_cfg["alerts_prefix"], alert), alert)

    def event(self, event: Event) -> None:
        if self.events_file:
            self.events_file.write(event)
        if self.opensearch and self._os_cfg.get("ship_events"):
            self.opensearch.enqueue(daily_index(self._os_cfg["events_prefix"], event), event)

    async def close(self) -> None:
        for f in (self.alerts_file, self.events_file):
            if f:
                f.close()
        if self.opensearch:
            await self.opensearch.close()
