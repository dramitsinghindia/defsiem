"""Durable on-disk spool for the agent (SQLite WAL).

Records stay in the spool until the server acknowledges the batch that
carried them, giving at-least-once delivery across network outages and
agent restarts. The spool is bounded: when full, the oldest records are
discarded and counted, so a long outage cannot fill the disk.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from typing import Any, Dict, Iterable, List, Optional, Tuple


class Spool:
    def __init__(self, path: str, max_records: int = 1_000_000) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()
        self.max_records = max_records
        self.dropped = 0
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY AUTOINCREMENT, rec TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS offsets (path TEXT PRIMARY KEY, inode INTEGER, offset INTEGER);
                CREATE TABLE IF NOT EXISTS fim (path TEXT PRIMARY KEY, meta TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """)
        os.chmod(path, 0o600)

    # ------------------------------------------------------------- queue
    def push(self, records: Iterable[Dict[str, Any]]) -> int:
        rows = [(json.dumps(r, separators=(",", ":"), default=str),) for r in records]
        if not rows:
            return 0
        with self._lock:
            self._db.execute("BEGIN")
            self._db.executemany("INSERT INTO queue(rec) VALUES (?)", rows)
            over = self._db.execute("SELECT COUNT(*) FROM queue").fetchone()[0] - self.max_records
            if over > 0:
                self._db.execute("DELETE FROM queue WHERE id IN (SELECT id FROM queue ORDER BY id LIMIT ?)", (over,))
                self.dropped += over
            self._db.execute("COMMIT")
        return len(rows)

    def peek(self, limit: int) -> List[Tuple[int, Dict[str, Any]]]:
        with self._lock:
            rows = self._db.execute("SELECT id, rec FROM queue ORDER BY id LIMIT ?", (limit,)).fetchall()
        return [(i, json.loads(r)) for i, r in rows]

    def ack(self, upto_id: int) -> None:
        with self._lock:
            self._db.execute("DELETE FROM queue WHERE id <= ?", (upto_id,))

    def depth(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]

    # ----------------------------------------------------------- offsets
    def get_offset(self, path: str) -> Optional[Tuple[int, int]]:
        with self._lock:
            row = self._db.execute("SELECT inode, offset FROM offsets WHERE path = ?", (path,)).fetchone()
        return (row[0], row[1]) if row else None

    def set_offset(self, path: str, inode: int, offset: int) -> None:
        with self._lock:
            self._db.execute("INSERT INTO offsets(path, inode, offset) VALUES (?,?,?) ON CONFLICT(path) "
                             "DO UPDATE SET inode = excluded.inode, offset = excluded.offset", (path, inode, offset))

    # --------------------------------------------------------------- FIM
    def fim_baseline(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {p: json.loads(m) for p, m in self._db.execute("SELECT path, meta FROM fim").fetchall()}

    def fim_replace(self, baseline: Dict[str, Dict[str, Any]]) -> None:
        with self._lock:
            self._db.execute("BEGIN")
            self._db.execute("DELETE FROM fim")
            self._db.executemany("INSERT INTO fim(path, meta) VALUES (?,?)",
                                 [(p, json.dumps(m)) for p, m in baseline.items()])
            self._db.execute("COMMIT")

    # ---------------------------------------------------------------- kv
    def kv_get(self, key: str) -> Optional[str]:
        with self._lock:
            row = self._db.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def kv_set(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute("INSERT INTO kv(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                             (key, value))

    def close(self) -> None:
        with self._lock:
            self._db.close()
