"""SQLite caching layer with TTL support."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from typing import Any


class ScanCache:
    """SQLite-backed cache for scan results with TTL expiration."""

    def __init__(self, db_path: str = "cache.db", default_ttl: int = 3600):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.default_ttl = default_ttl
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS cache (
                key TEXT PRIMARY KEY,
                tool TEXT,
                target TEXT,
                data TEXT,
                created_at REAL,
                ttl INTEGER
            );
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                tool TEXT,
                target TEXT,
                severity TEXT,
                title TEXT,
                data TEXT,
                created_at REAL
            );
            CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
        """)

    def _key(self, tool: str, target: str, options: str = "") -> str:
        return hashlib.sha256(f"{tool}:{target}:{options}".encode()).hexdigest()

    def get(self, tool: str, target: str, options: str = "") -> Any | None:
        row = self.conn.execute(
            "SELECT data, created_at, ttl FROM cache WHERE key=?",
            (self._key(tool, target, options),),
        ).fetchone()
        if row and (time.time() - row[1]) < row[2]:
            return json.loads(row[0])
        return None

    def set(
        self, tool: str, target: str, options: str, data: Any, ttl: int | None = None
    ) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO cache VALUES (?,?,?,?,?,?)",
            (
                self._key(tool, target, options),
                tool,
                target,
                json.dumps(data, default=str),
                time.time(),
                ttl or self.default_ttl,
            ),
        )
        self.conn.commit()

    def store_finding(self, finding: Any) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?)",
            (
                finding.id,
                finding.source_tool,
                finding.target,
                finding.severity.value,
                finding.title,
                json.dumps(finding.to_dict(), default=str),
                time.time(),
            ),
        )
        self.conn.commit()

    def get_findings(self, target: str | None = None, severity: str | None = None) -> list[dict]:
        query = "SELECT data FROM findings WHERE 1=1"
        params: list[str] = []
        if target:
            query += " AND target=?"
            params.append(target)
        if severity:
            query += " AND severity=?"
            params.append(severity)
        query += " ORDER BY created_at DESC"
        rows = self.conn.execute(query, params).fetchall()
        return [json.loads(row[0]) for row in rows]

    def clear_expired(self) -> int:
        now = time.time()
        cursor = self.conn.execute(
            "DELETE FROM cache WHERE (? - created_at) >= ttl", (now,)
        )
        self.conn.commit()
        return cursor.rowcount

    def close(self) -> None:
        self.conn.close()
