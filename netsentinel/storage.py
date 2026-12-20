"""SQLite persistence layer with WAL mode and parameterized queries."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Mapping, Optional

from netsentinel.config import DEFAULT_DB_PATH, SQLITE_BUSY_TIMEOUT_MS
from netsentinel.privacy import (
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    redact_text,
    sanitize_data,
)

_CREATE_SCANS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    score REAL,
    payload_json TEXT NOT NULL
);
"""

_CREATE_SCANS_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_scans_created_at
ON scans (created_at DESC, id DESC);
"""


class ScanRepository:
    """Thread-safe SQLite scan history repository using WAL mode."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        *,
        allow_loopback: bool = False,
        allow_private: bool = False,
    ) -> None:
        self.db_path: Path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        raw_db = str(self.db_path)
        if (
            any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_db)
            or is_symlink_or_reparse(self.db_path)
            or has_symlink_or_reparse_ancestor(self.db_path)
        ):
            raise ValueError(f"Invalid or unsafe SQLite database path: {redact_text(raw_db, allow_loopback=allow_loopback, allow_private=allow_private)}")
        self.allow_loopback: bool = allow_loopback
        self.allow_private: bool = allow_private
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if is_symlink_or_reparse(self.db_path) or has_symlink_or_reparse_ancestor(self.db_path):
            raise ValueError(f"Invalid or unsafe SQLite database path: {redact_text(str(self.db_path), allow_loopback=self.allow_loopback, allow_private=self.allow_private)}")
        conn = sqlite3.connect(str(self.db_path), timeout=SQLITE_BUSY_TIMEOUT_MS / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(f"PRAGMA busy_timeout={int(SQLITE_BUSY_TIMEOUT_MS)};")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute(_CREATE_SCANS_TABLE_SQL)
            conn.execute(_CREATE_SCANS_INDEX_SQL)
            conn.commit()
        finally:
            conn.close()

    def get_pragmas(self) -> dict[str, Any]:
        """Inspect active SQLite WAL and busy_timeout settings."""
        conn = self._connect()
        try:
            journal = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            busy = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
            return {"journal_mode": str(journal), "busy_timeout": int(busy)}
        finally:
            conn.close()

    def save_scan(
        self,
        *,
        scan_type: str,
        target: str,
        payload: Mapping[str, Any],
        status: str = "completed",
        score: Optional[float] = None,
    ) -> int:
        """Persist a sanitized diagnostic scan record and return its row ID."""
        clean_type = str(scan_type).strip().lower()
        clean_target = redact_text(
            str(target).strip(),
            allow_loopback=self.allow_loopback,
            allow_private=self.allow_private,
        )
        sanitized_payload = sanitize_data(
            dict(payload),
            allow_loopback=self.allow_loopback,
            allow_private=self.allow_private,
        )
        created_at = datetime.now(timezone.utc).isoformat()
        payload_json = json.dumps(sanitized_payload, ensure_ascii=False)

        conn = self._connect()
        try:
            cur = conn.execute(
                """
                INSERT INTO scans (created_at, scan_type, target, status, score, payload_json)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (created_at, clean_type, clean_target, status, score, payload_json),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()

    def get_scan(self, scan_id: int) -> Optional[dict[str, Any]]:
        """Retrieve a single scan record by ID."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT id, created_at, scan_type, target, status, score, payload_json
                FROM scans
                WHERE id = ?;
                """,
                (int(scan_id),),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_dict(row)
        finally:
            conn.close()

    def list_scans(
        self,
        *,
        limit: int = 50,
        scan_type: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """List recent scans ordered newest-first."""
        if isinstance(limit, bool):
            raise ValueError("limit must be a positive integer.")
        safe_limit = max(1, min(int(limit), 500))
        conn = self._connect()
        try:
            if scan_type:
                rows = conn.execute(
                    """
                    SELECT id, created_at, scan_type, target, status, score, payload_json
                    FROM scans
                    WHERE scan_type = ?
                    ORDER BY id DESC
                    LIMIT ?;
                    """,
                    (scan_type.strip().lower(), safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, created_at, scan_type, target, status, score, payload_json
                    FROM scans
                    ORDER BY id DESC
                    LIMIT ?;
                    """,
                    (safe_limit,),
                ).fetchall()
            return [self._row_to_dict(r) for r in rows]
        finally:
            conn.close()

    def delete_scan(self, scan_id: int) -> bool:
        """Delete a single scan record by ID."""
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM scans WHERE id = ?;", (int(scan_id),))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def clear_scans(self) -> int:
        """Remove all scan records and return deleted row count."""
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM scans;")
            conn.commit()
            return int(cur.rowcount)
        finally:
            conn.close()

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "created_at": str(row["created_at"]),
            "scan_type": str(row["scan_type"]),
            "target": str(row["target"]),
            "status": str(row["status"]),
            "score": row["score"],
            "payload": json.loads(row["payload_json"]),
        }
