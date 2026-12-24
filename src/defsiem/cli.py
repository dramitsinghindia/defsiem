"""``defsiem`` command-line interface."""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import sys
from typing import List, Optional

from . import __version__


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        doc = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"), "level": record.levelname,
               "logger": record.name, "msg": record.getMessage()}
        if record.exc_info:
            doc["exc"] = self.formatException(record.exc_info)
        return json.dumps(doc)


def _logging(level: str, fmt: str) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonFormatter() if fmt == "json" else
                         logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    logging.basicConfig(level=getattr(logging, level.upper()), handlers=[handler], force=True)


def _secret(env: str, file: Optional[str], prompt: str) -> str:
    if file:
        with open(file, encoding="utf-8") as fh:
            return fh.read().strip()
    raw = os.environ.get(env, "")
    if raw.strip():
        return raw.strip()
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    raise SystemExit(f"error: provide ${env} or a --*-file (secrets are never accepted as arguments)")


# ------------------------------------------------------------------ server
def cmd_server_run(a) -> int:
    from .config import load_server_config
    from .server.core import DefSIEMServer
    asyncio.run(DefSIEMServer(load_server_config(a.config)).serve_forever())
    return 0


def _server(a):
    from .config import load_server_config
    from .server.core import DefSIEMServer
    return DefSIEMServer(load_server_config(a.config))


def cmd_server_init(a) -> int:
    srv = _server(a)
    print(json.dumps({"data_dir": str(srv.data_dir), "ca_cert": srv.cfg["tls"]["ca_cert"],
                      "rules": len(srv.engine.rules)}, indent=2))
    return 0


def cmd_user_add(a) -> int:
    srv = _server(a)
    pw = _secret("DEFSIEM_NEW_PASSWORD", a.password_file, f"Password for {a.username}: ")
    srv.add_user(a.username, pw, a.role, actor="cli")
    print(f"user {a.username} ({a.role}) saved")
    return 0


def cmd_token(a) -> int:
    srv = _server(a)
    print(srv.store.create_enrollment_token("cli", a.ttl_hours, a.uses, a.description))
    srv.store.audit("cli", "enrollment_token.create", a.description, {"uses": a.uses})
    return 0


def cmd_agents(a) -> int:
    srv = _server(a)
    rows = srv.store.list_agents()
    print(json.dumps(rows, indent=2) if a.json else "\n".join(
        f"{r['id']}  {r['name']:<30} {r['status']:<8} {'online' if r['connected'] else 'offline':<8} "
        f"last_seen={r['last_seen'] or '-'} events={r['events_received']}" for r in rows) or "no agents")
    return 0


def cmd_alerts(a) -> int:
    srv = _server(a)
    total, rows = srv.store.list_alerts(status=a.status, severity=a.severity, rule_id=a.rule, q=a.q, limit=a.limit)
    if a.json:
        print(json.dumps({"total": total, "items": rows}, indent=2))
    else:
        for r in rows:
            print(f"{r['ts']}  {r['severity']:<8} {r['rule_id']:<12} {r['status']:<12} {r['summary']}")
        print(f"{total} alert(s)", file=sys.stderr)
    return 0


def cmd_revoke(a) -> int:
    srv = _server(a)
    if not srv.revoke_agent(a.agent_id, "cli"):
        print(f"agent {a.agent_id} not found", file=sys.stderr)
        return 1
    print(f"agent {a.agent_id} revoked")
    return 0


def cmd_bundle_import(a) -> int:
    from .airgap import BundleError
    srv = _server(a)
    try:
        m = srv.import_bundle(a.bundle, actor="cli")
    except (BundleError, ValueError) as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({k: m[k] for k in ("sequence", "created", "description", "signer", "installed")}, indent=2))
    return 0


# ------------------------------------------------------------------- agent
def cmd_agent_enroll(a) -> int:
    from .agent.runtime import enroll
    from .config import load_agent_config
    cfg = load_agent_config(a.config)
    token = _secret("DEFSIEM_ENROLLMENT_TOKEN", a.token_file, "Enrollment token: ")
    print(asyncio.run(enroll(cfg, token)))
    return 0


def cmd_agent_service_run(a) -> int:
    """Entry point used by the Windows Service Control Manager."""
    if sys.platform != "win32":
        print("service-run is only available on Windows", file=sys.stderr)
        return 2
    import logging.handlers
    from pathlib import Path

    from .agent.runtime import Agent, enroll, is_enrolled
    from .agent.winservice import run_as_service
    from .config import load_agent_config
    cfg = load_agent_config(a.config)
    log_dir = Path(cfg["state_dir"])
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(log_dir / "agent.log", maxBytes=10 * 1024 * 1024, backupCount=5,
                                                   encoding="utf-8")
    handler.setFormatter(_JsonFormatter())
    logging.basicConfig(level=logging.getLogger().level or logging.INFO, handlers=[handler], force=True)

    def make_agent():
        if not is_enrolled(cfg):
            token_file = a.token_file or str(Path(cfg["state_dir"]).parent / "enrollment.token")
            with open(token_file, encoding="utf-8") as fh:
                asyncio.run(enroll(cfg, fh.read().strip()))
            try:  # one-time secret: remove it once used
                os.remove(token_file)
            except OSError:
                pass
        return Agent(cfg)
    return run_as_service(make_agent)


def cmd_agent_run(a) -> int:
    from .agent.runtime import Agent, enroll, is_enrolled
    from .config import load_agent_config
    cfg = load_agent_config(a.config)
    if not is_enrolled(cfg):
        if not a.auto_enroll:
            raise SystemExit("agent is not enrolled: run 'defsiem agent enroll' or pass --auto-enroll")
        token = _secret("DEFSIEM_ENROLLMENT_TOKEN", a.token_file, "Enrollment token: ")
        delay = 2.0
        while True:
            try:
                asyncio.run(enroll(cfg, token))
                break
            except (OSError, asyncio.TimeoutError) as exc:  # server not up yet
                logging.getLogger("defsiem.agent").warning("enrollment failed (%s); retrying in %.0fs", exc, delay)
                import time
                time.sleep(delay)
                delay = min(delay * 2, 60)

    async def main() -> None:
        await Agent(cfg).run()
    asyncio.run(main())
    return 0


# ------------------------------------------------------------ rules/decode
def cmd_rules_validate(a) -> int:
    from .engine import load_rules
    from .intel import IntelStore
    from .server.core import BUILTIN_RULES
    rules = load_rules(a.paths or [BUILTIN_RULES], IntelStore())
    for r in sorted(rules, key=lambda r: r.id):
        print(f"{r.id:<14} {r.severity:<9} {r.kind:<10} {r.name}")
    print(f"{len(rules)} rule(s) valid", file=sys.stderr)
    return 0


def cmd_rules_test(a) -> int:
    from .decoders import decode
    from .engine import Engine, load_rules
    from .intel import IntelStore
    from .server.core import BUILTIN_RULES
    intel = IntelStore()
    if a.intel:
        intel.load_dir(a.intel)
    engine = Engine(load_rules(a.rules or [BUILTIN_RULES], intel), intel)
    src = open(a.logs, encoding="utf-8") if a.logs != "-" else sys.stdin
    n = 0
    with src:
        for line in src:
            if not line.strip():
                continue
            n += 1
            for alert in engine.process(decode(line, {"format": a.format})):
                print(json.dumps({"rule": alert["rule"]["id"], "severity": alert["rule"]["severity"],
                                  "summary": alert["rule"]["summary"], "correlation": alert.get("correlation")}))
    print(f"{n} line(s), {engine.stats['alerts']} alert(s)", file=sys.stderr)
    return 0


def cmd_decode(a) -> int:
    from .decoders import decode
    for line in sys.stdin:
        if line.strip():
            print(json.dumps(decode(line, {"format": a.format})))
    return 0


# ------------------------------------------------------------------ bundle
def cmd_bundle_keygen(a) -> int:
    from .airgap import keygen
    kid = keygen(a.private, a.public)
    print(f"key id {kid}\nprivate: {a.private} (keep offline)\npublic:  {a.public} (configure in bundles.trust_keys)")
    return 0


def cmd_bundle_create(a) -> int:
    from .airgap import create_bundle
    m = create_bundle(a.output, a.key, a.sequence, a.rules, a.intel, a.packages, a.description)
    print(json.dumps({k: m[k] for k in ("sequence", "signer", "sections", "bundle_sha256")} |
                     {"files": len(m["files"]), "output": a.output}, indent=2))
    return 0


def cmd_bundle_verify(a) -> int:
    from .airgap import BundleError, load_public_keys, read_bundle
    try:
        m, _ = read_bundle(a.bundle, load_public_keys(a.trust))
    except BundleError as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({k: m[k] for k in ("sequence", "created", "description", "signer", "sections")} |
                     {"files": len(m["files"]), "valid": True}, indent=2))
    return 0


# --------------------------------------------------------------------- pki
def cmd_pki_init(a) -> int:
    from . import pki
    os.makedirs(a.out, exist_ok=True)
    created = pki.ensure_server_pki(os.path.join(a.out, "ca.pem"), os.path.join(a.out, "ca-key.pem"),
                                    os.path.join(a.out, "server.pem"), os.path.join(a.out, "server-key.pem"),
                                    a.san or ["localhost", "127.0.0.1"])
    print(json.dumps({"ca_created": created[0], "server_cert_created": created[1], "dir": a.out}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="defsiem", description="DefSIEM - SIEM for closed and air-gapped networks")
    p.add_argument("--version", action="version", version=f"defsiem {__version__}")
    p.add_argument("--log-level", default=os.environ.get("DEFSIEM_LOG_LEVEL", "info"))
    p.add_argument("--log-format", choices=["text", "json"], default=os.environ.get("DEFSIEM_LOG_FORMAT", "text"))
    sub = p.add_subparsers(dest="cmd", required=True)

    srv = sub.add_parser("server", help="run and administer the DefSIEM server").add_subparsers(dest="sub", required=True)
    def scmd(name: str, fn, help_: str) -> argparse.ArgumentParser:
        sp = srv.add_parser(name, help=help_)
        sp.add_argument("--config", "-c", default=os.environ.get("DEFSIEM_CONFIG", "/etc/defsiem/server.yml"))
        sp.set_defaults(fn=fn)
        return sp
    scmd("run", cmd_server_run, "run the server")
    scmd("init", cmd_server_init, "initialise data dir, PKI and database")
    sp = scmd("user-add", cmd_user_add, "create or update a console user")
    sp.add_argument("--username", required=True)
    sp.add_argument("--role", choices=["viewer", "analyst", "admin"], default="analyst")
    sp.add_argument("--password-file")
    sp = scmd("token", cmd_token, "create an agent enrollment token")
    sp.add_argument("--uses", type=int, default=1)
    sp.add_argument("--ttl-hours", type=int, default=24)
    sp.add_argument("--description", default="cli")
    sp = scmd("agents", cmd_agents, "list enrolled agents")
    sp.add_argument("--json", action="store_true")
    sp = scmd("alerts", cmd_alerts, "list alerts")
    sp.add_argument("--rule")
    sp.add_argument("--status")
    sp.add_argument("--severity")
    sp.add_argument("-q")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--json", action="store_true")
    sp = scmd("revoke", cmd_revoke, "revoke an agent")
    sp.add_argument("agent_id")
    sp = scmd("import-bundle", cmd_bundle_import, "verify and apply an offline bundle")
    sp.add_argument("bundle")

    ag = sub.add_parser("agent", help="run the endpoint agent").add_subparsers(dest="sub", required=True)
    for name, fn in (("enroll", cmd_agent_enroll), ("run", cmd_agent_run), ("service-run", cmd_agent_service_run)):
        sp = ag.add_parser(name)
        sp.add_argument("--config", "-c", default=os.environ.get("DEFSIEM_AGENT_CONFIG", "/etc/defsiem/agent.yml"))
        sp.add_argument("--token-file")
        sp.set_defaults(fn=fn)
        if name == "run":
            sp.add_argument("--auto-enroll", action="store_true", help="enroll first if no identity exists")

    rl = sub.add_parser("rules", help="validate and test detection rules offline").add_subparsers(dest="sub", required=True)
    sp = rl.add_parser("validate")
    sp.add_argument("paths", nargs="*")
    sp.set_defaults(fn=cmd_rules_validate)
    sp = rl.add_parser("test")
    sp.add_argument("--rules", action="append")
    sp.add_argument("--intel")
    sp.add_argument("--logs", default="-")
    sp.add_argument("--format", default="auto", choices=["auto", "syslog", "json", "web", "raw"])
    sp.set_defaults(fn=cmd_rules_test)

    sp = sub.add_parser("decode", help="decode log lines from stdin to normalised JSON")
    sp.add_argument("--format", default="auto", choices=["auto", "syslog", "json", "web", "raw"])
    sp.set_defaults(fn=cmd_decode)

    bd = sub.add_parser("bundle", help="signed offline update bundles").add_subparsers(dest="sub", required=True)
    sp = bd.add_parser("keygen")
    sp.add_argument("--private", required=True)
    sp.add_argument("--public", required=True)
    sp.set_defaults(fn=cmd_bundle_keygen)
    sp = bd.add_parser("create")
    sp.add_argument("--key", required=True)
    sp.add_argument("--sequence", type=int, required=True)
    sp.add_argument("--rules")
    sp.add_argument("--intel")
    sp.add_argument("--packages")
    sp.add_argument("--description", default="")
    sp.add_argument("--output", "-o", required=True)
    sp.set_defaults(fn=cmd_bundle_create)
    sp = bd.add_parser("verify")
    sp.add_argument("--trust", action="append", required=True)
    sp.add_argument("bundle")
    sp.set_defaults(fn=cmd_bundle_verify)

    pk = sub.add_parser("pki", help="certificate utilities").add_subparsers(dest="sub", required=True)
    sp = pk.add_parser("init", help="create a CA and server certificate in a directory")
    sp.add_argument("--out", required=True)
    sp.add_argument("--san", action="append")
    sp.set_defaults(fn=cmd_pki_init)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _logging(args.log_level, args.log_format)
    try:
        return int(args.fn(args) or 0)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
