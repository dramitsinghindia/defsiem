"""DefSIEM agent runtime: enrollment and the acknowledged mTLS transport."""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import platform
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import __version__, pki
from ..config import Config, split_hostport
from ..schema import secure_dir
from .collectors import FileIntegrity, FileTail, Journald, inventory_event, lifecycle_event
from .spool import Spool

log = logging.getLogger("defsiem.agent")


def _paths(cfg: Config) -> Dict[str, Path]:
    d = Path(cfg["state_dir"])
    return {"dir": d, "key": d / "agent-key.pem", "cert": d / "agent.pem", "ca": d / "ca.pem",
            "identity": d / "identity.json", "spool": d / "spool.db"}


def is_enrolled(cfg: Config) -> bool:
    p = _paths(cfg)
    return all(p[k].exists() for k in ("key", "cert", "identity"))


def _client_ctx(cafile: str, certfile: Optional[str] = None, keyfile: Optional[str] = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if certfile:
        ctx.load_cert_chain(certfile, keyfile)
    return ctx


async def enroll(cfg: Config, token: str) -> str:
    """Enroll with the server: the private key is generated locally and never transmitted."""
    p = _paths(cfg)
    secure_dir(p["dir"])
    if not os.path.exists(cfg["ca_cert"]):
        raise RuntimeError(f"server CA certificate {cfg['ca_cert']} not found (distribute it with the installer)")
    key = pki.new_key()
    csr = pki.build_csr(key, cfg["name"])
    host, port = split_hostport(cfg["enrollment"], 1515)
    ctx = _client_ctx(cfg["ca_cert"])
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ctx, server_hostname=cfg.get("server_name") or host), timeout=30)
    try:
        writer.write(json.dumps({"type": "enroll", "token": token, "name": cfg["name"], "csr": csr.decode(),
                                 "version": __version__}).encode() + b"\n")
        await writer.drain()
        resp = json.loads(await asyncio.wait_for(reader.readline(), timeout=30) or b"{}")
    finally:
        writer.close()
    if not isinstance(resp, dict):
        resp = {}
    if resp.get("type") != "enrolled" or not all(
            isinstance(resp.get(k), str) and resp.get(k) for k in ("agent_id", "cert", "ca")):
        raise RuntimeError(f"enrollment refused: {resp.get('error', 'no response')}")
    pki.write_private(str(p["key"]), pki.key_pem(key))
    pki.write_public(str(p["cert"]), resp["cert"].encode())
    pki.write_public(str(p["ca"]), resp["ca"].encode())
    p["identity"].write_text(json.dumps({"agent_id": resp["agent_id"], "name": cfg["name"],
                                         "server": cfg["server"], "enrolled": time.time()}, indent=2))
    log.info("enrolled as %s", resp["agent_id"])
    return resp["agent_id"]


class Agent:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.paths = _paths(cfg)
        self.identity = json.loads(self.paths["identity"].read_text())
        self.spool = Spool(str(self.paths["spool"]), int(cfg["spool"]["max_events"]))
        self.batch_max = int(cfg["batch"]["max_events"])
        self.flush = float(cfg["batch"]["flush_seconds"])
        self._stop = asyncio.Event()
        self._wake = asyncio.Event()
        self.connected = False
        self.sent = 0
        col = cfg["collect"]
        self.tails = [FileTail(self.spool, f["path"], f.get("format", "auto"), f.get("dataset", ""))
                      for f in col.get("files", [])]
        self.journald = Journald(self.spool, col["journald"].get("units")) if col["journald"].get("enabled") else None
        fim = col["fim"]
        self.fim = FileIntegrity(self.spool, fim["paths"], socket.gethostname()) if fim.get("enabled") else None
        self.winevt = None
        wcfg = col.get("windows_eventlog", {})
        if wcfg.get("enabled"):
            if sys.platform == "win32":
                from .windows_eventlog import WindowsEventLog
                self.winevt = WindowsEventLog(self.spool, wcfg.get("channels", []), wcfg.get("start", "end"))
            else:
                log.warning("collect.windows_eventlog is enabled but this is not Windows; ignoring")
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    # -------------------------------------------------------------- collect
    async def _collect_loop(self, name: str, fn, interval: float) -> None:
        while not self._stop.is_set():
            try:
                records = await asyncio.to_thread(fn)
                if isinstance(records, int):        # collector spooled directly (bookmark safety)
                    if records:
                        self._wake.set()
                elif records:
                    await asyncio.to_thread(self.spool.push, records)
                    self._wake.set()
            except Exception:
                log.exception("collector %s failed", name)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=interval)

    def _tail_all(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for t in self.tails:
            out.extend(t.poll())
        return out

    # ------------------------------------------------------------- transport
    async def _session(self) -> None:
        host, port = split_hostport(self.cfg["server"], 1514)
        ctx = _client_ctx(str(self.paths["ca"]) if self.paths["ca"].exists() else self.cfg["ca_cert"],
                          str(self.paths["cert"]), str(self.paths["key"]))
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=self.cfg.get("server_name") or host,
                                    limit=16 * 1024 * 1024), timeout=30)

        pending: Optional["asyncio.Future[bytes]"] = None

        def _reading() -> "asyncio.Future[bytes]":
            nonlocal pending
            if pending is None:
                pending = asyncio.ensure_future(reader.readline())
            return pending

        async def recv(timeout: float = 60) -> Dict[str, Any]:
            nonlocal pending
            fut = _reading()
            line = await asyncio.wait_for(asyncio.shield(fut), timeout=timeout)
            pending = None
            if not line:
                raise ConnectionError("server closed the connection")
            msg = json.loads(line)
            if not isinstance(msg, dict):
                raise ValueError("server sent a non-object message")
            return msg

        async def send(msg: Dict[str, Any]) -> Dict[str, Any]:
            writer.write(json.dumps(msg, separators=(",", ":"), default=str).encode() + b"\n")
            await writer.drain()
            return await recv()

        try:
            welcome = await send({"type": "hello", "agent": {"name": self.cfg["name"], "version": __version__,
                                                             "os": platform.platform()}})
            if welcome.get("type") != "welcome":
                raise ConnectionError(f"server refused session: {welcome.get('error')}")
            self.connected = True
            log.info("connected to %s:%d as %s", host, port, welcome.get("agent_id"))
            seq = 0
            last_io = time.monotonic()
            while not self._stop.is_set():
                batch = await asyncio.to_thread(self.spool.peek, self.batch_max)
                if batch:
                    seq += 1
                    resp = await send({"type": "batch", "seq": seq, "records": [r for _, r in batch]})
                    if resp.get("type") == "ack" and resp.get("seq") == seq:
                        await asyncio.to_thread(self.spool.ack, batch[-1][0])
                        self.sent += len(batch)
                    elif resp.get("type") == "busy":
                        await asyncio.sleep(float(resp.get("retry_after", 2)))
                    else:
                        raise ConnectionError(f"unexpected response {resp}")
                    last_io = time.monotonic()
                    continue
                if time.monotonic() - last_io > 30:
                    await send({"type": "ping"})
                    last_io = time.monotonic()
                # Idle: wait for new data, but also watch the socket so a server-side
                # close (revocation, restart) is noticed immediately.
                self._wake.clear()
                wake = asyncio.ensure_future(self._wake.wait())
                try:
                    done, _ = await asyncio.wait({wake, _reading()}, timeout=self.flush,
                                                 return_when=asyncio.FIRST_COMPLETED)
                finally:
                    wake.cancel()
                if pending is not None and pending.done():
                    msg = await recv()
                    raise ConnectionError(f"server sent unsolicited message: {msg.get('error') or msg}")
        finally:
            self.connected = False
            if pending is not None and not pending.done():
                pending.cancel()
            writer.close()

    async def _transport_loop(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            try:
                await self._session()
                backoff = 1.0
            except (OSError, ConnectionError, ssl.SSLError, asyncio.TimeoutError, ValueError) as exc:
                log.warning("server connection failed: %s (retry in %.0fs, %d record(s) spooled)", exc, backoff,
                            self.spool.depth())
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self._stop.wait(), timeout=backoff)
                backoff = min(backoff * 2, 60.0)

    # ------------------------------------------------------------------- run
    async def run(self, install_signals: bool = True) -> None:
        loop = asyncio.get_running_loop()
        self._loop = loop
        if install_signals:
            for sig in (signal.SIGTERM, signal.SIGINT):
                try:
                    loop.add_signal_handler(sig, self._stop.set)
                except (NotImplementedError, RuntimeError):  # Windows event loops
                    if threading.current_thread() is threading.main_thread():
                        signal.signal(sig, lambda *_: loop.call_soon_threadsafe(self._stop.set))
            if hasattr(signal, "SIGBREAK") and threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGBREAK, lambda *_: loop.call_soon_threadsafe(self._stop.set))
        self.spool.push([lifecycle_event("agent_started", agent={"version": __version__})])
        col = self.cfg["collect"]
        tasks = [loop.create_task(self._transport_loop())]
        if self.tails:
            tasks.append(loop.create_task(self._collect_loop("files", self._tail_all, 1.0)))
        if self.journald:
            tasks.append(loop.create_task(self._collect_loop("journald", self.journald.poll, 2.0)))
        if self.fim:
            tasks.append(loop.create_task(self._collect_loop("fim", self.fim.poll,
                                                             float(col["fim"]["interval_seconds"]))))
        if self.winevt:
            tasks.append(loop.create_task(self._collect_loop(
                "windows_eventlog", self.winevt.poll, float(col["windows_eventlog"].get("interval_seconds", 2)))))
        if col["inventory"].get("enabled"):
            tasks.append(loop.create_task(self._collect_loop("inventory", lambda: [inventory_event(self.cfg["name"])],
                                                             float(col["inventory"]["interval_seconds"]))))
        log.info("DefSIEM agent %s started (%d file(s), journald=%s, fim=%s, windows_eventlog=%s)", __version__,
                 len(self.tails), bool(self.journald), bool(self.fim),
                 [c.name for c in self.winevt.channels] if self.winevt else False)
        await self._stop.wait()
        # Report shutdown, then give the transport a moment to deliver it.
        self.spool.push([lifecycle_event("agent_stopped")])
        self._wake.set()
        deadline = time.monotonic() + 5
        self._stop.clear()
        while self.connected and self.spool.depth() and time.monotonic() < deadline:
            await asyncio.sleep(0.2)
        self._stop.set()
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.spool.close()

    def stop(self) -> None:
        """Request shutdown; safe to call from any thread (e.g. the Windows SCM handler)."""
        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is not loop:
                loop.call_soon_threadsafe(self._stop.set)
                return
        self._stop.set()
