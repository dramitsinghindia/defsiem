"""Server-side state in SQLite (WAL): alerts and triage, cases, agents,
enrollment tokens, users and an append-only audit log.

Events and alerts are *also* shipped to OpenSearch for search and long-term
retention; SQLite holds the operational working set the console needs.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .schema import iso_ts, new_id, utcnow

ALERT_STATUSES = ("new", "acknowledged", "in_progress", "closed", "false_positive")
CASE_STATUSES = ("open", "in_progress", "closed")
SEVERITIES = ("info", "low", "medium", "high", "critical")

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, rule_id TEXT NOT NULL, rule_name TEXT, level INTEGER,
    severity TEXT, status TEXT NOT NULL DEFAULT 'new', assignee TEXT, agent_id TEXT, agent_name TEXT,
    host TEXT, source_ip TEXT, user_name TEXT, summary TEXT, case_id TEXT, doc TEXT NOT NULL,
    updated TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS ix_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS ix_alerts_rule ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS ix_alerts_case ON alerts(case_id);
CREATE TABLE IF NOT EXISTS alert_notes (
    id TEXT PRIMARY KEY, alert_id TEXT NOT NULL, ts TEXT NOT NULL, author TEXT NOT NULL, text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_notes_alert ON alert_notes(alert_id);
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT, severity TEXT NOT NULL, status TEXT NOT NULL,
    assignee TEXT, created TEXT NOT NULL, updated TEXT NOT NULL, created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL, enrolled_at TEXT NOT NULL,
    last_seen TEXT, ip TEXT, version TEXT, os TEXT, cert_fingerprint TEXT NOT NULL,
    events_received INTEGER NOT NULL DEFAULT 0, connected INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, created TEXT NOT NULL, created_by TEXT NOT NULL,
    expires TEXT NOT NULL, uses_left INTEGER NOT NULL, description TEXT
);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL, created TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0, last_login TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    target TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auth_throttle (
    bucket TEXT NOT NULL, ts REAL NOT NULL, expires REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_auth_throttle_bucket ON auth_throttle(bucket);
CREATE INDEX IF NOT EXISTS ix_auth_throttle_expires ON auth_throttle(expires);
"""


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path: str) -> None:
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.executescript(SCHEMA)
        if path != ":memory:":
            os.chmod(path, 0o600)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _exec(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, tuple(args))

    def _rows(self, sql: str, args: Iterable[Any] = ()) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, tuple(args)).fetchall()]

    def _one(self, sql: str, args: Iterable[Any] = ()) -> Optional[Dict[str, Any]]:
        rows = self._rows(sql, args)
        return rows[0] if rows else None

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, action: str, target: str = "", detail: Any = None) -> None:
        self._exec("INSERT INTO audit(ts, actor, action, target, detail) VALUES (?,?,?,?,?)",
                   (iso_ts(), actor, action, target, json.dumps(detail) if detail is not None else None))

    def audit_log(self, limit: int = 200, offset: int = 0) -> List[Dict[str, Any]]:
        return self._rows("SELECT * FROM audit ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))

    # -------------------------------------------------------------- throttling
    def _throttle_cleanup(self, now: float) -> None:
        self._db.execute("DELETE FROM auth_throttle WHERE expires <= ?", (now,))

    def throttle_blocked(self, bucket: str, limit: int, window: float,
                         now: Optional[float] = None) -> bool:
        """True when ``bucket`` has reached ``limit`` failures in ``window`` seconds.

        Failure history is stored in SQLite (wall-clock timestamps) so lockouts
        survive server restarts and are shared by processes using the same DB.
        """
        if limit <= 0 or window <= 0:
            return False
        now = time.time() if now is None else float(now)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._throttle_cleanup(now)
                row = self._db.execute(
                    "SELECT COUNT(*) AS n FROM auth_throttle WHERE bucket = ? AND expires > ?",
                    (bucket, now)).fetchone()
                self._db.execute("COMMIT")
            except Exception:
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        return int(row["n"]) >= limit

    def throttle_failure(self, bucket: str, limit: int, window: float,
                         now: Optional[float] = None) -> None:
        """Record one failure for ``bucket``, retaining at most ``limit`` entries."""
        if limit <= 0 or window <= 0:
            return
        now = time.time() if now is None else float(now)
        expires = now + window
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._throttle_cleanup(now)
                row = self._db.execute(
                    "SELECT COUNT(*) AS n FROM auth_throttle WHERE bucket = ? AND expires > ?",
                    (bucket, now)).fetchone()
                if int(row["n"]) < limit:
                    self._db.execute(
                        "INSERT INTO auth_throttle(bucket, ts, expires) VALUES (?,?,?)",
                        (bucket, now, expires))
                    self._db.execute(
                        "DELETE FROM auth_throttle WHERE bucket = ? AND rowid NOT IN "
                        "(SELECT rowid FROM auth_throttle WHERE bucket = ? ORDER BY ts DESC, rowid DESC LIMIT ?)",
                        (bucket, bucket, limit))
                self._db.execute("COMMIT")
            except Exception:
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def throttle_reset(self, bucket: str) -> None:
        self._exec("DELETE FROM auth_throttle WHERE bucket = ?", (bucket,))

    # ----------------------------------------------------------------- alerts
    def insert_alert(self, alert: Dict[str, Any]) -> None:
        def mapping(value: Any) -> Dict[str, Any]:
            return value if isinstance(value, dict) else {}

        rule = mapping(alert.get("rule"))
        agent = mapping(alert.get("agent"))
        host = mapping(alert.get("host"))
        source = mapping(alert.get("source"))
        user = mapping(alert.get("user"))
        alert_id = str(alert.get("id") or new_id())
        ts = str(alert.get("@timestamp") or iso_ts())
        self._exec(
            "INSERT OR IGNORE INTO alerts(id, ts, rule_id, rule_name, level, severity, status, agent_id, "
            "agent_name, host, source_ip, user_name, summary, doc, updated) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (alert_id, ts, rule.get("id") or "unknown", rule.get("name"), rule.get("level"),
             rule.get("severity"), alert.get("status", "new"), agent.get("id"), agent.get("name"),
             host.get("hostname") or host.get("name"), source.get("ip"), user.get("name"),
             rule.get("summary"), json.dumps(alert, default=str), ts))

    def list_alerts(self, status: Optional[str] = None, severity: Optional[str] = None,
                    rule_id: Optional[str] = None, q: Optional[str] = None, case_id: Optional[str] = None,
                    since: Optional[str] = None, limit: int = 100, offset: int = 0) -> Tuple[int, List[Dict[str, Any]]]:
        where, args = [], []
        for col, val in (("status", status), ("severity", severity), ("rule_id", rule_id), ("case_id", case_id)):
            if val:
                vals = val.split(",")
                where.append(f"{col} IN ({','.join('?' * len(vals))})")
                args.extend(vals)
        if since:
            where.append("ts >= ?")
            args.append(since)
        if q:
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{escaped}%"
            where.append("(summary LIKE ? ESCAPE '\\' OR rule_name LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' "
                         "OR source_ip LIKE ? ESCAPE '\\' OR user_name LIKE ? ESCAPE '\\' "
                         "OR agent_name LIKE ? ESCAPE '\\')")
            args.extend([like] * 6)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        total = self._one(f"SELECT COUNT(*) AS n FROM alerts {clause}", args)["n"]
        rows = self._rows(
            f"SELECT id, ts, rule_id, rule_name, level, severity, status, assignee, agent_id, agent_name, host, "
            f"source_ip, user_name, summary, case_id, updated FROM alerts {clause} "
            f"ORDER BY ts DESC LIMIT ? OFFSET ?", args + [limit, offset])
        return total, rows

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        row = self._one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        if not row:
            return None
        doc = json.loads(row.pop("doc"))
        doc.update({k: row[k] for k in ("status", "assignee", "case_id", "updated")})
        doc["notes"] = self._rows("SELECT id, ts, author, text FROM alert_notes WHERE alert_id = ? ORDER BY ts",
                                  (alert_id,))
        return doc

    def update_alert(self, alert_id: str, status: Optional[str] = None, assignee: Optional[str] = None,
                     case_id: Optional[str] = None) -> bool:
        sets, args = ["updated = ?"], [iso_ts()]
        if status is not None:
            if status not in ALERT_STATUSES:
                raise ValueError(f"status must be one of {ALERT_STATUSES}")
            sets.append("status = ?")
            args.append(status)
        if assignee is not None:
            sets.append("assignee = ?")
            args.append(assignee or None)
        if case_id is not None:
            sets.append("case_id = ?")
            args.append(case_id or None)
        cur = self._exec(f"UPDATE alerts SET {', '.join(sets)} WHERE id = ?", args + [alert_id])
        return cur.rowcount > 0

    def add_note(self, alert_id: str, author: str, text: str) -> Dict[str, Any]:
        note = {"id": new_id(), "alert_id": alert_id, "ts": iso_ts(), "author": author, "text": text}
        self._exec("INSERT INTO alert_notes(id, alert_id, ts, author, text) VALUES (?,?,?,?,?)",
                   (note["id"], alert_id, note["ts"], author, text))
        return note

    def alert_stats(self, since: str) -> Dict[str, Any]:
        by_sev = {r["severity"]: r["n"] for r in self._rows(
            "SELECT severity, COUNT(*) AS n FROM alerts WHERE ts >= ? GROUP BY severity", (since,))}
        by_status = {r["status"]: r["n"] for r in self._rows(
            "SELECT status, COUNT(*) AS n FROM alerts GROUP BY status")}
        top_rules = self._rows(
            "SELECT rule_id, rule_name, severity, COUNT(*) AS n FROM alerts WHERE ts >= ? "
            "GROUP BY rule_id ORDER BY n DESC LIMIT 10", (since,))
        top_sources = self._rows(
            "SELECT source_ip, COUNT(*) AS n FROM alerts WHERE ts >= ? AND source_ip IS NOT NULL "
            "GROUP BY source_ip ORDER BY n DESC LIMIT 10", (since,))
        timeline = self._rows(
            "SELECT substr(ts, 1, 13) AS hour, COUNT(*) AS n FROM alerts WHERE ts >= ? GROUP BY hour ORDER BY hour",
            (since,))
        return {"by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES}, "by_status": by_status,
                "top_rules": top_rules, "top_sources": top_sources, "timeline": timeline}

    def purge_alerts(self, older_than_days: int) -> int:
        cutoff = iso_ts(utcnow() - _dt.timedelta(days=older_than_days))
        with self._lock:
            self._db.execute("DELETE FROM alert_notes WHERE alert_id IN (SELECT id FROM alerts WHERE ts < ?)",
                             (cutoff,))
            return self._db.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,)).rowcount

    # ------------------------------------------------------------------ cases
    def create_case(self, title: str, severity: str, created_by: str, description: str = "",
                    assignee: Optional[str] = None) -> Dict[str, Any]:
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        now = iso_ts()
        case = {"id": "case-" + new_id()[:12], "title": title, "description": description, "severity": severity,
                "status": "open", "assignee": assignee, "created": now, "updated": now, "created_by": created_by}
        self._exec(
            "INSERT INTO cases(id, title, description, severity, status, assignee, created, updated, created_by) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (case["id"], title, description, severity, "open", assignee, now, now, created_by))
        return case

    def list_cases(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        sql = ("SELECT c.*, (SELECT COUNT(*) FROM alerts a WHERE a.case_id = c.id) AS alert_count FROM cases c")
        if status:
            return self._rows(sql + " WHERE c.status = ? ORDER BY c.updated DESC", (status,))
        return self._rows(sql + " ORDER BY c.updated DESC")

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        case = self._one("SELECT * FROM cases WHERE id = ?", (case_id,))
        if case:
            case["alerts"] = self.list_alerts(case_id=case_id, limit=1000)[1]
        return case

    def update_case(self, case_id: str, **fields: Any) -> bool:
        allowed = {"title", "description", "severity", "status", "assignee"}
        sets, args = ["updated = ?"], [iso_ts()]
        for key, val in fields.items():
            if key not in allowed or val is None:
                continue
            if key == "status" and val not in CASE_STATUSES:
                raise ValueError(f"status must be one of {CASE_STATUSES}")
            if key == "severity" and val not in SEVERITIES:
                raise ValueError(f"severity must be one of {SEVERITIES}")
            sets.append(f"{key} = ?")
            args.append(val)
        return self._exec(f"UPDATE cases SET {', '.join(sets)} WHERE id = ?", args + [case_id]).rowcount > 0

    # ----------------------------------------------------------------- agents
    def create_enrollment_token(self, created_by: str, ttl_hours: int = 24, uses: int = 1,
                                description: str = "", token: Optional[str] = None,
                                replace: bool = True) -> str:
        token = token or secrets.token_urlsafe(32)
        expires = iso_ts(utcnow() + _dt.timedelta(hours=ttl_hours))
        verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
        self._exec(f"{verb} INTO enrollment_tokens(id, token_hash, created, created_by, expires, "
                   "uses_left, description) VALUES (?,?,?,?,?,?,?)",
                   (new_id()[:12], _hash_token(token), iso_ts(), created_by, expires, uses, description))
        return token

    def delete_enrollment_token_hash(self, token_hash: str) -> int:
        return self._exec("DELETE FROM enrollment_tokens WHERE token_hash = ?", (token_hash,)).rowcount

    def consume_enrollment_token(self, token: str) -> bool:
        cur = self._exec(
            "UPDATE enrollment_tokens SET uses_left = uses_left - 1 "
            "WHERE token_hash = ? AND uses_left > 0 AND expires >= ?",
            (_hash_token(token), iso_ts()))
        return cur.rowcount > 0

    def list_tokens(self) -> List[Dict[str, Any]]:
        return self._rows("SELECT id, created, created_by, expires, uses_left, description FROM enrollment_tokens "
                          "ORDER BY created DESC")

    def register_agent(self, agent_id: str, name: str, fingerprint: str, ip: str = "") -> None:
        self._exec("INSERT INTO agents(id, name, status, enrolled_at, ip, cert_fingerprint) VALUES (?,?,?,?,?,?)",
                   (agent_id, name, "active", iso_ts(), ip, fingerprint))

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        return self._one("SELECT * FROM agents WHERE id = ?", (agent_id,))

    def list_agents(self) -> List[Dict[str, Any]]:
        return self._rows("SELECT id, name, status, enrolled_at, last_seen, ip, version, os, events_received, "
                          "connected FROM agents ORDER BY name")

    def agent_seen(self, agent_id: str, events: int = 0, connected: Optional[bool] = None, **meta: Any) -> None:
        sets, args = ["last_seen = ?", "events_received = events_received + ?"], [iso_ts(), events]
        if connected is not None:
            sets.append("connected = ?")
            args.append(1 if connected else 0)
        for key in ("ip", "version", "os"):
            if meta.get(key):
                sets.append(f"{key} = ?")
                args.append(str(meta[key])[:200])
        self._exec(f"UPDATE agents SET {', '.join(sets)} WHERE id = ?", args + [agent_id])

    def set_agent_status(self, agent_id: str, status: str) -> bool:
        return self._exec("UPDATE agents SET status = ?, connected = 0 WHERE id = ?",
                          (status, agent_id)).rowcount > 0

    def reset_connections(self) -> None:
        self._exec("UPDATE agents SET connected = 0")

    # ------------------------------------------------------------------ users
    def upsert_user(self, username: str, password_hash: str, role: str) -> None:
        self._exec("INSERT INTO users(username, password_hash, role, created) VALUES (?,?,?,?) "
                   "ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, role = excluded.role",
                   (username, password_hash, role, iso_ts()))

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        return self._one("SELECT * FROM users WHERE username = ?", (username,))

    def list_users(self) -> List[Dict[str, Any]]:
        return self._rows("SELECT username, role, created, disabled, last_login FROM users ORDER BY username")

    def set_user_disabled(self, username: str, disabled: bool) -> bool:
        return self._exec("UPDATE users SET disabled = ? WHERE username = ?",
                          (1 if disabled else 0, username)).rowcount > 0

    def touch_login(self, username: str) -> None:
        self._exec("UPDATE users SET last_login = ? WHERE username = ?", (iso_ts(), username))

    def user_count(self) -> int:
        return self._one("SELECT COUNT(*) AS n FROM users")["n"]

    # --------------------------------------------------------------------- kv
    def kv_get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self._one("SELECT value FROM kv WHERE key = ?", (key,))
        return row["value"] if row else default

    def kv_set(self, key: str, value: str) -> None:
        self._exec("INSERT INTO kv(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   (key, value))
