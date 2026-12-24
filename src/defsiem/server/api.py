"""DefSIEM REST API (``/api/v1``) and the offline web console (``/``).

Roles: viewer (read) < analyst (triage, cases, rule testing) < admin
(users, agents, enrollment tokens, bundles, audit log). Every mutating call
is written to the audit log.
"""
from __future__ import annotations

import datetime as _dt
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__
from ..airgap import MAX_ARCHIVE_BYTES, BundleError
from ..engine import RuleError
from ..schema import iso_ts, utcnow
from ..store import ALERT_STATUSES, CASE_STATUSES, SEVERITIES
from .auth import DUMMY_PASSWORD_HASH, ROLES, role_allows, verify_password

CONSOLE_DIR = Path(__file__).resolve().parent / "console"
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "Cache-Control": "no-store",
}


class Login(BaseModel):
    username: str = Field(max_length=128)
    password: str = Field(max_length=1024)


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    assignee: Optional[str] = Field(default=None, max_length=100)
    case_id: Optional[str] = Field(default=None, max_length=100)


class Note(BaseModel):
    text: str = Field(min_length=1, max_length=10000)


class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    severity: str = "medium"
    description: str = Field(default="", max_length=10000)
    assignee: Optional[str] = Field(default=None, max_length=100)
    alert_ids: List[str] = Field(default_factory=list, max_length=1000)


class CaseUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=10000)
    severity: Optional[str] = None
    status: Optional[str] = None
    assignee: Optional[str] = Field(default=None, max_length=100)
    add_alert_ids: List[str] = Field(default_factory=list, max_length=1000)


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-z][a-z0-9_.-]{2,31}$")
    password: str = Field(max_length=1024)
    role: str = "analyst"


class TokenIn(BaseModel):
    ttl_hours: int = Field(default=24, ge=1, le=24 * 30)
    uses: int = Field(default=1, ge=1, le=10000)
    description: str = Field(default="", max_length=512)


class RuleTest(BaseModel):
    rule_yaml: Optional[str] = Field(default=None, max_length=512 * 1024)
    rule_id: Optional[str] = None
    logs: List[str] = Field(min_length=1, max_length=10000)


LOGIN_MAX_FAILURES = 10
LOGIN_FAILURE_WINDOW = 900.0


def create_app(server) -> FastAPI:  # server: DefSIEMServer
    # No Swagger/ReDoc pages: they load assets from public CDNs (unusable offline, blocked by CSP).
    app = FastAPI(title="DefSIEM API", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url="/api/openapi.json")
    store = server.store

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    def user(request: Request) -> Dict[str, Any]:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, "missing bearer token")
        claims = server.tokens.verify(auth[7:].strip())
        if not claims:
            raise HTTPException(401, "invalid or expired token")
        row = store.get_user(claims["sub"])
        if not row or row["disabled"]:
            raise HTTPException(401, "account disabled")
        return {"username": row["username"], "role": row["role"]}

    def need(role: str):
        def dep(u: Dict[str, Any] = Depends(user)) -> Dict[str, Any]:
            if not role_allows(u["role"], role):
                raise HTTPException(403, f"requires role '{role}'")
            return u
        return dep

    viewer, analyst, admin = need("viewer"), need("analyst"), need("admin")

    # ------------------------------------------------------------ health
    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz():
        ready = server.queue is not None and server.queue.qsize() < server.queue.maxsize
        return JSONResponse({"ready": ready}, status_code=200 if ready else 503)

    @app.get("/metrics", include_in_schema=False, response_class=PlainTextResponse)
    def metrics():
        def label(value: Any) -> str:
            return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')
        st = server.status()
        lines = [f'defsiem_info{{version="{label(__version__)}",site="{label(st["site"])}"}} 1',
                 f"defsiem_uptime_seconds {st['uptime_seconds']}",
                 f"defsiem_rules_loaded {st['rules']}",
                 f"defsiem_queue_depth {st['queue_depth']}",
                 f"defsiem_agents_connected {st['agents_connected']}"]
        lines += [f"defsiem_{k}_total {v}" for k, v in sorted(st["metrics"].items())]
        lines += [f'defsiem_intel_indicators{{type="{label(k)}"}} {v}' for k, v in sorted(st["intel"].items())]
        return "\n".join(lines) + "\n"

    # -------------------------------------------------------------- auth
    login_failures: Dict[str, List[float]] = {}
    login_lock = threading.Lock()

    def _login_blocked(key: str) -> bool:
        now = time.monotonic()
        with login_lock:
            recent = [t for t in login_failures.get(key, []) if now - t < LOGIN_FAILURE_WINDOW]
            if recent:
                login_failures[key] = recent
            else:
                login_failures.pop(key, None)
            return len(recent) >= LOGIN_MAX_FAILURES

    def _login_failed(key: str) -> None:
        now = time.monotonic()
        with login_lock:
            recent = [t for t in login_failures.get(key, []) if now - t < LOGIN_FAILURE_WINDOW]
            recent.append(now)
            login_failures[key] = recent[-LOGIN_MAX_FAILURES:]
            if len(login_failures) > 4096:
                for old in list(login_failures)[:1024]:
                    if old != key:
                        login_failures.pop(old, None)

    @app.post("/api/v1/auth/login")
    def login(body: Login, request: Request):
        row = store.get_user(body.username)
        ip = request.client.host if request.client else "?"
        key = f"{ip}\0{body.username.lower()}"
        if _login_blocked(key):
            raise HTTPException(429, "too many failed login attempts; try again later",
                                headers={"Retry-After": str(int(LOGIN_FAILURE_WINDOW))})
        valid = verify_password(body.password, row["password_hash"] if row else DUMMY_PASSWORD_HASH)
        if not row or row["disabled"] or not valid:
            _login_failed(key)
            store.audit(body.username[:64], "auth.login_failed", ip)
            raise HTTPException(401, "invalid credentials")
        with login_lock:
            login_failures.pop(key, None)
        store.touch_login(row["username"])
        store.audit(row["username"], "auth.login", ip)
        return {"token": server.tokens.issue(row["username"], row["role"]), "role": row["role"],
                "expires_in": server.tokens.ttl}

    @app.get("/api/v1/me")
    def me(u=Depends(viewer)):
        return u

    # ------------------------------------------------------------ status
    @app.get("/api/v1/status")
    def status(u=Depends(viewer)):
        return server.status()

    @app.get("/api/v1/stats")
    def stats(hours: int = 24, u=Depends(viewer)):
        since = iso_ts(utcnow() - _dt.timedelta(hours=max(1, min(hours, 24 * 90))))
        return store.alert_stats(since)

    # ------------------------------------------------------------ alerts
    @app.get("/api/v1/alerts")
    def list_alerts(status: Optional[str] = None, severity: Optional[str] = None, rule_id: Optional[str] = None,
                    q: Optional[str] = None, case_id: Optional[str] = None, hours: Optional[int] = None,
                    limit: int = 100, offset: int = 0, u=Depends(viewer)):
        since = iso_ts(utcnow() - _dt.timedelta(hours=max(1, min(hours, 24 * 90)))) if hours else None
        total, items = store.list_alerts(status, severity, rule_id, q, case_id, since,
                                         max(1, min(limit, 1000)), max(0, offset))
        return {"total": total, "items": items}

    @app.get("/api/v1/alerts/{alert_id}")
    def get_alert(alert_id: str, u=Depends(viewer)):
        doc = store.get_alert(alert_id)
        if not doc:
            raise HTTPException(404, "alert not found")
        return doc

    @app.patch("/api/v1/alerts/{alert_id}")
    def update_alert(alert_id: str, body: AlertUpdate, u=Depends(analyst)):
        if body.status is not None and body.status not in ALERT_STATUSES:
            raise HTTPException(422, f"status must be one of {ALERT_STATUSES}")
        if body.case_id and not store.get_case(body.case_id):
            raise HTTPException(404, "case not found")
        if not store.update_alert(alert_id, body.status, body.assignee, body.case_id):
            raise HTTPException(404, "alert not found")
        store.audit(u["username"], "alert.update", alert_id, body.model_dump(exclude_none=True))
        return store.get_alert(alert_id)

    @app.post("/api/v1/alerts/{alert_id}/notes", status_code=201)
    def add_note(alert_id: str, body: Note, u=Depends(analyst)):
        if not store.get_alert(alert_id):
            raise HTTPException(404, "alert not found")
        note = store.add_note(alert_id, u["username"], body.text)
        store.audit(u["username"], "alert.note", alert_id)
        return note

    # ------------------------------------------------------------- cases
    @app.get("/api/v1/cases")
    def list_cases(status: Optional[str] = None, u=Depends(viewer)):
        return {"items": store.list_cases(status)}

    @app.post("/api/v1/cases", status_code=201)
    def create_case(body: CaseIn, u=Depends(analyst)):
        if body.severity not in SEVERITIES:
            raise HTTPException(422, f"severity must be one of {SEVERITIES}")
        for aid in body.alert_ids:
            if not store.get_alert(aid):
                raise HTTPException(404, f"alert not found: {aid}")
        case = store.create_case(body.title, body.severity, u["username"], body.description, body.assignee)
        for aid in body.alert_ids:
            store.update_alert(aid, status="in_progress", case_id=case["id"])
        store.audit(u["username"], "case.create", case["id"], {"alerts": body.alert_ids})
        return store.get_case(case["id"])

    @app.get("/api/v1/cases/{case_id}")
    def get_case(case_id: str, u=Depends(viewer)):
        case = store.get_case(case_id)
        if not case:
            raise HTTPException(404, "case not found")
        return case

    @app.patch("/api/v1/cases/{case_id}")
    def update_case(case_id: str, body: CaseUpdate, u=Depends(analyst)):
        if body.status is not None and body.status not in CASE_STATUSES:
            raise HTTPException(422, f"status must be one of {CASE_STATUSES}")
        if body.severity is not None and body.severity not in SEVERITIES:
            raise HTTPException(422, f"severity must be one of {SEVERITIES}")
        for aid in body.add_alert_ids:
            if not store.get_alert(aid):
                raise HTTPException(404, f"alert not found: {aid}")
        if not store.update_case(case_id, title=body.title, description=body.description, severity=body.severity,
                                 status=body.status, assignee=body.assignee):
            raise HTTPException(404, "case not found")
        for aid in body.add_alert_ids:
            store.update_alert(aid, case_id=case_id)
        if body.status == "closed":
            for a in store.get_case(case_id)["alerts"]:
                if a["status"] not in ("closed", "false_positive"):
                    store.update_alert(a["id"], status="closed")
        store.audit(u["username"], "case.update", case_id, body.model_dump(exclude_none=True))
        return store.get_case(case_id)

    # ------------------------------------------------------------ agents
    @app.get("/api/v1/agents")
    def agents(u=Depends(viewer)):
        return {"items": store.list_agents()}

    @app.post("/api/v1/agents/{agent_id}/revoke")
    def revoke(agent_id: str, u=Depends(admin)):
        if not server.revoke_agent(agent_id, u["username"]):
            raise HTTPException(404, "agent not found")
        return {"id": agent_id, "status": "revoked"}

    @app.get("/api/v1/enrollment-tokens")
    def tokens(u=Depends(admin)):
        return {"items": store.list_tokens()}

    @app.post("/api/v1/enrollment-tokens", status_code=201)
    def new_token(body: TokenIn, u=Depends(admin)):
        token = store.create_enrollment_token(u["username"], body.ttl_hours, body.uses, body.description)
        store.audit(u["username"], "enrollment_token.create", body.description, {"uses": body.uses})
        return {"token": token, "ttl_hours": body.ttl_hours, "uses": body.uses,
                "note": "shown once; distribute to agents out of band"}

    # ------------------------------------------------------------- rules
    @app.get("/api/v1/rules")
    def rules(u=Depends(viewer)):
        return {"items": [r.meta() for r in sorted(server.engine.rules, key=lambda r: r.id)]}

    @app.post("/api/v1/rules/reload")
    def reload_rules(u=Depends(admin)):
        try:
            n = server.reload_rules()
        except (RuleError, ValueError) as exc:
            raise HTTPException(422, str(exc))
        store.audit(u["username"], "rules.reload", str(n))
        return {"rules": n}

    @app.post("/api/v1/rules/test")
    def test_rule(body: RuleTest, u=Depends(analyst)):
        if not body.rule_yaml and not body.rule_id:
            raise HTTPException(422, "give rule_yaml or rule_id")
        try:
            return server.test_rule(body.rule_yaml, body.rule_id, body.logs)
        except (RuleError, ValueError) as exc:
            raise HTTPException(422, str(exc))

    # ----------------------------------------------------- intel/bundles
    @app.get("/api/v1/intel")
    def intel(u=Depends(viewer)):
        return {"indicators": server.intel.stats()}

    @app.post("/api/v1/bundles")
    async def upload_bundle(file: UploadFile = File(...), u=Depends(admin)):
        fd, path = tempfile.mkstemp(suffix=".tar.gz")
        try:
            written = 0
            with os.fdopen(fd, "wb") as fh:
                while chunk := await file.read(1024 * 1024):
                    written += len(chunk)
                    if written > MAX_ARCHIVE_BYTES:
                        raise BundleError("bundle archive exceeds size limit")
                    fh.write(chunk)
            manifest = server.import_bundle(path, u["username"])
        except (BundleError, RuleError) as exc:
            store.audit(u["username"], "bundle.rejected", file.filename or "", {"error": str(exc)})
            raise HTTPException(422, str(exc))
        finally:
            os.unlink(path)
        return {k: manifest.get(k) for k in ("sequence", "created", "description", "signer", "installed")}

    # ------------------------------------------------------- users/audit
    @app.get("/api/v1/users")
    def users(u=Depends(admin)):
        return {"items": store.list_users(), "roles": list(ROLES)}

    @app.post("/api/v1/users", status_code=201)
    def add_user(body: UserIn, u=Depends(admin)):
        try:
            server.add_user(body.username, body.password, body.role, u["username"])
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        return {"username": body.username, "role": body.role}

    @app.post("/api/v1/users/{username}/disable")
    def disable_user(username: str, u=Depends(admin)):
        if username == u["username"]:
            raise HTTPException(422, "you cannot disable yourself")
        if not store.set_user_disabled(username, True):
            raise HTTPException(404, "user not found")
        store.audit(u["username"], "user.disable", username)
        return {"username": username, "disabled": True}

    @app.get("/api/v1/audit")
    def audit(limit: int = 200, offset: int = 0, u=Depends(admin)):
        return {"items": store.audit_log(max(1, min(limit, 1000)), max(0, offset))}

    if CONSOLE_DIR.is_dir():
        app.mount("/", StaticFiles(directory=str(CONSOLE_DIR), html=True), name="console")
    return app
