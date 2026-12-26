"""DefSIEM server runtime.

Listeners (all asyncio, one process):
  * 1514/tcp  agent channel - mutual TLS, newline-delimited JSON, acknowledged batches
  * 1515/tcp  enrollment    - TLS; one-time token + CSR -> signed agent certificate
  * 5514/udp+tcp syslog     - network devices (RFC 3164 / 5424, octet-counted or LF framed)
  * 6514/tcp     syslog TLS - the same, encrypted (RFC 5425); Kavach EDR forwards alerts this way. Off by default
  * 8443/tcp  REST API + web console (HTTPS, JWT, RBAC)

Pipeline: listener -> bounded queue -> decode -> detection engine -> store + outputs.
Agents get back-pressure (``busy``) instead of silent loss when the queue is full.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import signal
import ssl
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography import x509

from .. import __version__, pki
from ..airgap import BundleError, apply_bundle, load_public_keys
from ..config import Config, read_secret, split_hostport
from ..decoders import decode
from ..engine import Engine, RuleError, compile_rule, load_rules
from ..intel import IntelStore
from ..outputs import Outputs
from ..schema import Event, get_field, iso_ts, new_id, secure_dir, set_field
from ..store import Store
from .auth import ROLES, TokenIssuer, check_password_policy, hash_password, load_or_create_secret

log = logging.getLogger("defsiem.server")

BUILTIN_RULES = str(Path(__file__).resolve().parent.parent / "rules")
MAX_LINE = 16 * 1024 * 1024
MAX_BATCH = 5000


class DefSIEMServer:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.data_dir = Path(cfg["data_dir"])
        secure_dir(self.data_dir)
        tls = cfg["tls"]
        created = pki.ensure_server_pki(tls["ca_cert"], tls["ca_key"], tls["server_cert"], tls["server_key"],
                                        tls["server_sans"])
        if any(created):
            log.info("PKI initialised (ca_created=%s, server_cert_created=%s)", *created)
        self.ca_cert = pki.load_cert(tls["ca_cert"])
        self.ca_key = pki.load_key(tls["ca_key"])
        self.store = Store(str(self.data_dir / "defsiem.db"))
        self.intel = IntelStore()
        self.intel.load_dir(cfg["intel_dir"])
        self.engine = Engine(self._load_rules(), self.intel, site=cfg["site"])
        password = read_secret(env=cfg["outputs"]["opensearch"].get("password_env", ""))
        self.outputs = Outputs(cfg["outputs"], password)
        self.tokens = TokenIssuer(load_or_create_secret(cfg["auth"]["jwt_secret_file"]),
                                  int(cfg["auth"]["token_ttl_seconds"]))
        self.metrics: Counter = Counter()
        self.started = time.time()
        self.queue: Optional[asyncio.Queue] = None
        self._stop: Optional[asyncio.Event] = None
        self._servers: List[Any] = []
        self._connections: Dict[str, asyncio.StreamWriter] = {}
        self._bootstrap()

    # ------------------------------------------------------------- bootstrap
    def _bootstrap(self) -> None:
        boot = self.cfg["bootstrap"]
        admin_pw = read_secret(env=boot.get("admin_password_env", ""))
        if admin_pw and self.store.user_count() == 0:
            check_password_policy(admin_pw)
            self.store.upsert_user("admin", hash_password(admin_pw), "admin")
            self.store.audit("system", "user.bootstrap", "admin")
            log.info("bootstrap administrator 'admin' created")
        token = read_secret(env=boot.get("enrollment_token_env", ""))
        previous = self.store.kv_get("bootstrap.enrollment_token_hash") or None
        current = hashlib.sha256(token.encode()).hexdigest() if token else None
        if previous and previous != current:
            # Rotating or removing the environment secret revokes the old token.
            self.store.delete_enrollment_token_hash(previous)
            log.info("bootstrap enrollment token revoked")
        if token:
            # Never reset uses_left/expires for an existing bootstrap token on restart.
            self.store.create_enrollment_token("system", ttl_hours=24 * 365, uses=100000,
                                               description="bootstrap (environment)", token=token,
                                               replace=False)
        if (previous or "") != (current or ""):
            self.store.kv_set("bootstrap.enrollment_token_hash", current or "")

    # ----------------------------------------------------------------- rules
    def rule_paths(self) -> List[str]:
        paths = [BUILTIN_RULES] if self.cfg["rules"].get("builtin", True) else []
        return paths + list(self.cfg["rules"]["dirs"])

    def _load_rules(self):
        return load_rules(self.rule_paths(), self.intel)

    def reload_rules(self) -> int:
        rules = self._load_rules()
        self.engine.set_rules(rules)
        log.info("loaded %d rules", len(rules))
        return len(rules)

    def reload_intel(self) -> Dict[str, int]:
        self.intel.load_dir(self.cfg["intel_dir"])
        return self.intel.stats()

    # ------------------------------------------------------------------- TLS
    def ssl_context(self, client_auth: bool, name: str = "server") -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        tls = self.cfg["tls"]
        ctx.load_cert_chain(tls.get(f"{name}_cert") or tls["server_cert"], tls.get(f"{name}_key") or tls["server_key"])
        if client_auth:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(self.cfg["tls"]["ca_cert"])
        return ctx

    # -------------------------------------------------------------- pipeline
    def submit(self, item: Tuple[str, Any, Dict[str, Any]]) -> bool:
        assert self.queue is not None
        try:
            self.queue.put_nowait(item)
            return True
        except asyncio.QueueFull:
            self.metrics["queue_dropped"] += 1
            return False

    def capacity(self) -> int:
        assert self.queue is not None
        return self.queue.maxsize - self.queue.qsize()

    def process(self, kind: str, payload: Any, ctx: Dict[str, Any]) -> List[Event]:
        """Decode/enrich one record and run detection. Synchronous and side-effecting."""
        if not isinstance(ctx, dict):
            ctx = {}
        if kind == "raw":
            event = decode(str(payload), ctx)
        else:
            if not isinstance(payload, dict):
                raise ValueError("event payload must be a mapping")
            event = dict(payload)
            event.setdefault("@timestamp", iso_ts())
            ev = event.get("event")
            if not isinstance(ev, dict):
                ev = {}
                event["event"] = ev
            ev.setdefault("id", new_id())
            ev.setdefault("kind", "event")
        for key in ("agent", "host", "observer"):
            existing = event.get(key)
            merged = dict(existing) if isinstance(existing, dict) else {}
            if isinstance(ctx.get(key), dict):
                merged.update(ctx[key])
            event[key] = merged
        agent = ctx.get("agent")
        if not isinstance(agent, dict) or not agent.get("id"):
            agent = None
        if agent and not get_field(event, "host.hostname"):
            set_field(event, "host.hostname", agent.get("name"))
        set_field(event, "observer.site", self.cfg["site"])
        self.metrics["events_processed"] += 1
        if agent and get_field(event, "event.module") == "inventory":
            self.store.agent_seen(agent["id"], os=get_field(event, "host.os.full"),
                                  ip=get_field(event, "host.ip"), version=get_field(event, "agent.version"))
        self.outputs.event(event)
        alerts = self.engine.process(event)
        for alert in alerts:
            self.store.insert_alert(alert)
            self.outputs.alert(alert)
            self.metrics["alerts"] += 1
            self.metrics[f"alerts_{alert['rule']['severity']}"] += 1
        return alerts

    async def _worker(self) -> None:
        assert self.queue is not None
        while True:
            kind, payload, ctx = await self.queue.get()
            try:
                self.process(kind, payload, ctx)
            except Exception:
                self.metrics["process_errors"] += 1
                log.exception("failed to process record")
            finally:
                self.queue.task_done()

    # --------------------------------------------------------- agent channel
    @staticmethod
    async def _send(writer: asyncio.StreamWriter, msg: Dict[str, Any]) -> None:
        writer.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
        await writer.drain()

    def _peer_agent(self, writer: asyncio.StreamWriter) -> Optional[Dict[str, Any]]:
        sslobj = writer.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        if not der:
            return None
        cert = x509.load_der_x509_certificate(der)
        agent_id = pki.agent_id_from_cert(cert)
        if not agent_id:
            return None
        agent = self.store.get_agent(agent_id)
        if not agent or agent["status"] != "active" or agent["cert_fingerprint"] != pki.fingerprint(cert):
            return None
        return agent

    async def handle_agent(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("?", 0))[0]
        aid = None
        try:
            agent = self._peer_agent(writer)
            if not agent:
                self.metrics["agent_auth_rejected"] += 1
                log.warning("agent connection from %s rejected (unknown, revoked or superseded certificate)", peer)
                with contextlib.suppress(Exception):
                    await self._send(writer, {"type": "error", "error": "unauthorized"})
                return
            aid = agent["id"]
            old = self._connections.pop(aid, None)
            if old:
                old.close()
            self._connections[aid] = writer
            self.store.agent_seen(aid, connected=True, ip=peer)
            self.store.audit(aid, "agent.connected", aid, {"ip": peer})
            ctx_agent = {"id": aid, "name": agent["name"], "ip": peer}
            while True:
                line = await reader.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line)
                except ValueError:
                    await self._send(writer, {"type": "error", "error": "malformed json"})
                    continue
                if not isinstance(msg, dict):
                    await self._send(writer, {"type": "error", "error": "malformed message"})
                    continue
                mtype = msg.get("type")
                if mtype == "hello":
                    info = msg.get("agent")
                    if not isinstance(info, dict):
                        info = {}
                    self.store.agent_seen(aid, version=info.get("version"), os=info.get("os"))
                    await self._send(writer, {"type": "welcome", "agent_id": aid, "server_time": iso_ts(),
                                              "server_version": __version__})
                elif mtype == "ping":
                    self.store.agent_seen(aid)
                    await self._send(writer, {"type": "pong", "server_time": iso_ts()})
                elif mtype == "batch":
                    seq = msg.get("seq")
                    current = self.store.get_agent(aid)
                    if not current or current["status"] != "active":
                        # revoked out-of-band (e.g. CLI against the running server)
                        log.warning("agent %s revoked; closing its session", aid)
                        await self._send(writer, {"type": "error", "error": "unauthorized"})
                        break
                    records = msg.get("records") or []
                    if (not isinstance(records, list) or len(records) > MAX_BATCH or
                            any(not isinstance(rec, dict) or
                                (rec.get("ctx") is not None and not isinstance(rec.get("ctx"), dict)) or
                                ("raw" not in rec and not isinstance(rec.get("event"), dict))
                                for rec in records)):
                        await self._send(writer, {"type": "error", "seq": seq, "error": "invalid batch"})
                        continue
                    if self.capacity() < len(records):
                        self.metrics["agent_backpressure"] += 1
                        await self._send(writer, {"type": "busy", "seq": seq, "retry_after": 2})
                        continue
                    for rec in records:
                        ctx = dict(rec.get("ctx") or {})
                        ctx["agent"] = ctx_agent
                        if "raw" in rec:
                            self.submit(("raw", rec["raw"], ctx))
                        elif isinstance(rec.get("event"), dict):
                            self.submit(("event", rec["event"], ctx))
                    self.metrics["events_received_agent"] += len(records)
                    self.store.agent_seen(aid, events=len(records))
                    await self._send(writer, {"type": "ack", "seq": seq})
                else:
                    await self._send(writer, {"type": "error", "error": f"unknown message type {mtype!r}"})
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        except asyncio.LimitOverrunError:
            log.warning("agent %s sent an oversized frame", aid)
        finally:
            if aid is not None and self._connections.get(aid) is writer:
                del self._connections[aid]
                self.store.agent_seen(aid, connected=False)
            with contextlib.suppress(Exception):
                writer.close()

    # ------------------------------------------------------------ enrollment
    ENROLL_MAX_FAILURES = 10
    ENROLL_FAILURE_WINDOW = 900.0

    @staticmethod
    def _enroll_key(peer: str) -> str:
        return f"enroll\0{peer}"

    def _enroll_blocked(self, peer: str) -> bool:
        return self.store.throttle_blocked(self._enroll_key(peer), self.ENROLL_MAX_FAILURES,
                                          self.ENROLL_FAILURE_WINDOW)

    def _enroll_failed(self, peer: str) -> None:
        self.store.throttle_failure(self._enroll_key(peer), self.ENROLL_MAX_FAILURES,
                                    self.ENROLL_FAILURE_WINDOW)

    async def handle_enroll(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("?", 0))[0]
        try:
            if self._enroll_blocked(peer):
                await self._send(writer, {"type": "error", "error": "too many failed attempts"})
                return
            line = await asyncio.wait_for(reader.readline(), timeout=30)
            try:
                msg = json.loads(line or b"{}")
            except ValueError:
                await self._send(writer, {"type": "error", "error": "malformed json"})
                return
            if not isinstance(msg, dict):
                await self._send(writer, {"type": "error", "error": "expected enroll message with name and csr"})
                return
            name = str(msg.get("name", ""))[:128].strip()
            csr_pem = msg.get("csr")
            if (msg.get("type") != "enroll" or not name or not isinstance(csr_pem, str)
                    or not csr_pem.strip()):
                await self._send(writer, {"type": "error", "error": "expected enroll message with name and csr"})
                return
            try:
                pki.validate_agent_csr(csr_pem.encode())
            except (ValueError, TypeError) as exc:
                await self._send(writer, {"type": "error", "error": f"invalid csr: {exc}"})
                return
            token = msg.get("token")
            if not isinstance(token, str) or not self.store.consume_enrollment_token(token):
                self._enroll_failed(peer)
                self.store.audit(peer, "agent.enroll_denied", name)
                await self._send(writer, {"type": "error", "error": "invalid or expired enrollment token"})
                return
            self.store.throttle_reset(self._enroll_key(peer))
            agent_id = "agt-" + new_id()[:16]
            cert = pki.sign_agent_csr(self.ca_key, self.ca_cert, csr_pem.encode(), agent_id)
            self.store.register_agent(agent_id, name, pki.fingerprint(cert), peer)
            self.store.audit(peer, "agent.enrolled", agent_id, {"name": name})
            log.info("enrolled agent %s (%s) from %s", agent_id, name, peer)
            await self._send(writer, {"type": "enrolled", "agent_id": agent_id,
                                      "cert": pki.cert_pem(cert).decode(), "ca": pki.cert_pem(self.ca_cert).decode()})
        except asyncio.LimitOverrunError:
            log.warning("enrollment from %s sent an oversized frame", peer)
        except (ValueError, asyncio.TimeoutError, ConnectionError, ssl.SSLError) as exc:
            with contextlib.suppress(Exception):
                await self._send(writer, {"type": "error", "error": f"enrollment failed: {exc}"})
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    # ---------------------------------------------------------------- syslog
    def _syslog_ctx(self, peer: str) -> Dict[str, Any]:
        return {"format": "syslog", "dataset": "syslog", "observer": {"ip": peer, "type": "syslog"}}

    async def handle_syslog_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("?", 0))[0]
        ctx = self._syslog_ctx(peer)
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").rstrip("\r\n")
                # RFC 6587 octet counting: "<len> <msg>"
                count, sep, rest = text.partition(" ")
                if sep and count.isdigit() and rest.startswith("<"):
                    text = rest
                if text and self.submit(("raw", text, ctx)):
                    self.metrics["events_received_syslog"] += 1
        except (ConnectionError, ValueError, ssl.SSLError, asyncio.LimitOverrunError, asyncio.IncompleteReadError):
            pass  # ValueError: a line longer than MAX_LINE
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    class _SyslogUDP(asyncio.DatagramProtocol):
        def __init__(self, server: "DefSIEMServer") -> None:
            self.server = server

        def datagram_received(self, data: bytes, addr) -> None:
            text = data.decode("utf-8", "replace").strip()
            if text and self.server.submit(("raw", text, self.server._syslog_ctx(addr[0]))):
                self.server.metrics["events_received_syslog"] += 1

    # --------------------------------------------------------------- bundles
    def _validate_bundle_rules(self, files: Dict[str, bytes]) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for rel, data in files.items():
                dst = (root / rel).resolve()
                if root not in dst.parents:
                    raise BundleError(f"unsafe bundle rule path {rel!r}")
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            try:
                load_rules([tmp], self.intel)
            except (RuleError, ValueError) as exc:
                raise BundleError(f"bundle contains an invalid rule: {exc}") from exc

    def _validate_bundle_intel(self, files: Dict[str, bytes]) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for rel, data in files.items():
                dst = (root / rel).resolve()
                if root not in dst.parents:
                    raise BundleError(f"unsafe bundle intel path {rel!r}")
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            try:
                IntelStore().load_dir(tmp, strict=True)
            except (ValueError, OSError) as exc:
                raise BundleError(f"bundle contains invalid intel: {exc}") from exc

    def import_bundle(self, path: str, actor: str) -> Dict[str, Any]:
        trusted = load_public_keys(self.cfg["bundles"]["trust_keys"])
        last = int(self.store.kv_get("bundle.sequence", "0") or 0)
        manifest = apply_bundle(path, trusted, last, self.cfg["rules"]["dirs"][0], self.cfg["intel_dir"],
                                str(self.data_dir / "packages"), validate_rules=self._validate_bundle_rules,
                                validate_intel=self._validate_bundle_intel)
        if "intel" in manifest["installed"]:
            self.reload_intel()
        self.reload_rules()  # rules reference intel; reload either way
        # Record the applied sequence only after the new content is live.
        self.store.kv_set("bundle.sequence", str(manifest["sequence"]))
        self.store.kv_set("bundle.last", json.dumps({k: manifest.get(k) for k in
                                                     ("sequence", "created", "description", "signer", "installed")}))
        self.store.audit(actor, "bundle.imported", str(manifest["sequence"]),
                         {"signer": manifest["signer"], "sections": manifest["installed"]})
        return manifest

    # ---------------------------------------------------------- rule testing
    MAX_RULE_TEST_LOG_BYTES = 4 * 1024 * 1024

    def test_rule(self, rule_yaml: Optional[str], rule_id: Optional[str], lines: List[str]) -> Dict[str, Any]:
        if rule_yaml:
            if len(rule_yaml) > 512 * 1024:
                raise RuleError("rule YAML exceeds size limit")
            import yaml
            try:
                docs = [d for d in yaml.safe_load_all(rule_yaml) if d]
            except yaml.YAMLError as exc:
                raise RuleError(f"invalid YAML: {exc}") from exc
            docs = [x for d in docs for x in (d if isinstance(d, list) else [d])]
            if len(docs) > 100:
                raise RuleError("too many rules in one test request")
            rules = [compile_rule(d, self.intel, "test") for d in docs]
        else:
            rules = [r for r in self.engine.rules if r.id == rule_id]
            if not rules:
                raise RuleError(f"rule {rule_id} not found")
        engine = Engine(rules, self.intel, site=self.cfg["site"])
        events, alerts = [], []
        total = 0
        for line in lines[:10000]:
            if not isinstance(line, str):
                line = str(line)
            total += len(line)
            if len(line) > MAX_LINE or total > self.MAX_RULE_TEST_LOG_BYTES:
                raise RuleError("test logs exceed size limit")
            ev = decode(line, {"format": "auto"})
            events.append(ev)
            alerts.extend(engine.process(ev))
        return {"rules": [r.meta() for r in rules], "events": events[:200], "alerts": alerts}

    # ------------------------------------------------------------ housekeeping
    async def _housekeeping(self) -> None:
        last_purge = 0.0
        while True:
            await asyncio.sleep(60)
            try:
                self.engine.expire()
                if time.time() - last_purge > 86400:
                    n = self.store.purge_alerts(int(self.cfg["retention"]["alerts_days"]))
                    last_purge = time.time()
                    if n:
                        log.info("retention: purged %d alerts", n)
            except Exception:
                log.exception("housekeeping failed")

    # ------------------------------------------------------------------- run
    async def start(self) -> None:
        self.store.reset_connections()  # only the running server owns connection state
        self.queue = asyncio.Queue(maxsize=int(self.cfg["pipeline"]["queue_size"]))
        self._stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        listen = self.cfg["listen"]
        self._tasks = [loop.create_task(self._worker()), loop.create_task(self._housekeeping())]
        self._servers = []
        try:
            self.outputs.start()
            if listen.get("agents"):
                host, port = split_hostport(listen["agents"])
                self._servers.append(await asyncio.start_server(self.handle_agent, host, port,
                                                                ssl=self.ssl_context(True), limit=MAX_LINE))
                log.info("agent channel (mTLS) on %s:%d", host, port)
            if listen.get("enrollment"):
                host, port = split_hostport(listen["enrollment"])
                self._servers.append(await asyncio.start_server(self.handle_enroll, host, port,
                                                                ssl=self.ssl_context(False), limit=1024 * 1024))
                log.info("enrollment (TLS) on %s:%d", host, port)
            if listen.get("syslog_tcp"):
                host, port = split_hostport(listen["syslog_tcp"])
                self._servers.append(await asyncio.start_server(self.handle_syslog_tcp, host, port, limit=MAX_LINE))
                log.info("syslog tcp on %s:%d", host, port)
            if listen.get("syslog_udp"):
                host, port = split_hostport(listen["syslog_udp"])
                transport, _ = await loop.create_datagram_endpoint(lambda: self._SyslogUDP(self),
                                                                   local_addr=(host, port))
                self._servers.append(transport)
                log.info("syslog udp on %s:%d", host, port)
            if listen.get("syslog_tls"):
                host, port = split_hostport(listen["syslog_tls"])
                self._servers.append(await asyncio.start_server(self.handle_syslog_tcp, host, port,
                                                                ssl=self.ssl_context(False, "syslog"), limit=MAX_LINE))
                log.info("syslog tls on %s:%d", host, port)
        except Exception:
            for srv in self._servers:
                with contextlib.suppress(Exception):
                    srv.close()
            self._servers = []
            for task in self._tasks:
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks = []
            with contextlib.suppress(Exception):
                await self.outputs.close()
            raise

    def bound_port(self, index: int) -> int:
        srv = self._servers[index]
        return srv.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        for srv in self._servers:
            with contextlib.suppress(Exception):
                srv.close()
        self._servers = []
        for writer in list(self._connections.values()):
            with contextlib.suppress(Exception):
                writer.close()
        self._connections.clear()
        # Let the workers drain queued records before cancelling them.
        if self.queue is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.queue.join(), timeout=10)
        tasks = getattr(self, "_tasks", [])
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks = []
        await self.outputs.close()
        self.store.reset_connections()

    async def serve_forever(self) -> None:
        import uvicorn
        from .api import create_app

        await self.start()
        try:
            host, port = split_hostport(self.cfg["listen"]["api"])
            tls = self.cfg["tls"]
            ucfg = uvicorn.Config(create_app(self), host=host, port=port, log_level="warning",
                                  ssl_certfile=tls["server_cert"] if tls.get("api_tls", True) else None,
                                  ssl_keyfile=tls["server_key"] if tls.get("api_tls", True) else None,
                                  proxy_headers=False, server_header=False)
            api = uvicorn.Server(ucfg)
            api.install_signal_handlers = lambda: None  # we own signals
            loop = asyncio.get_running_loop()
            assert self._stop is not None
            for sig in (signal.SIGTERM, signal.SIGINT):
                try:
                    loop.add_signal_handler(sig, self._stop.set)
                except (NotImplementedError, RuntimeError):  # Windows event loops
                    signal.signal(sig, lambda *_: loop.call_soon_threadsafe(self._stop.set))
            api_task = loop.create_task(api.serve())
            stop_task = loop.create_task(self._stop.wait())
            log.info("DefSIEM server %s (site=%s) ready; API on https://%s:%d", __version__, self.cfg["site"],
                     host, port)
            try:
                await asyncio.wait({stop_task, api_task}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                if not stop_task.done():
                    stop_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await stop_task
            if not api_task.done():
                log.info("shutting down")
                api.should_exit = True
            # Propagate an API bind/serve failure; otherwise wait for a graceful uvicorn exit.
            await api_task
        finally:
            await self.stop()

    # --------------------------------------------------------------- helpers
    def add_user(self, username: str, password: str, role: str, actor: str) -> None:
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        check_password_policy(password)
        self.store.upsert_user(username, hash_password(password), role)
        self.store.audit(actor, "user.upsert", username, {"role": role})

    def revoke_agent(self, agent_id: str, actor: str) -> bool:
        ok = self.store.set_agent_status(agent_id, "revoked")
        conn = self._connections.pop(agent_id, None)
        if conn:
            conn.close()
        if ok:
            self.store.audit(actor, "agent.revoked", agent_id)
        return ok

    def status(self) -> Dict[str, Any]:
        return {"version": __version__, "site": self.cfg["site"], "uptime_seconds": int(time.time() - self.started),
                "rules": len(self.engine.rules), "intel": self.intel.stats(),
                "queue_depth": self.queue.qsize() if self.queue else 0,
                "agents_connected": len(self._connections), "metrics": dict(self.metrics),
                "engine": dict(self.engine.stats),
                "bundle": json.loads(self.store.kv_get("bundle.last", "null") or "null"),
                "opensearch": ({"sent": self.outputs.opensearch.sent, "dropped": self.outputs.opensearch.dropped}
                               if self.outputs.opensearch else None),
                "time": iso_ts()}
