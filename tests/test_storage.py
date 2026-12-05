"""Tests for SQLite WAL persistence and IP sanitization."""

from __future__ import annotations

from pathlib import Path

from netsentinel.config import REDACTED_IP_TOKEN
from netsentinel.storage import ScanRepository


def test_sqlite_wal_mode_and_busy_timeout(tmp_path: Path) -> None:
    db = tmp_path / "test.sqlite3"
    repo = ScanRepository(db_path=db)
    pragmas = repo.get_pragmas()
    assert pragmas["journal_mode"].lower() == "wal"
    assert pragmas["busy_timeout"] == 5000


def test_sqlite_crud_and_public_ip_redaction(tmp_path: Path) -> None:
    db = tmp_path / "scans.sqlite3"
    repo = ScanRepository(db_path=db, allow_loopback=True)

    scan_id = repo.save_scan(
        scan_type="ports",
        target="8.8.8.8",
        payload={"target": "8.8.8.8", "local": "127.0.0.1", "open_count": 1},
        score=1.0,
    )
    assert scan_id >= 1

    fetched = repo.get_scan(scan_id)
    assert fetched is not None
    assert fetched["target"] == REDACTED_IP_TOKEN
    assert fetched["payload"]["target"] == REDACTED_IP_TOKEN
    assert fetched["payload"]["local"] == "127.0.0.1"

    # Parameterized query safety against SQL injection-like filter
    listed = repo.list_scans(limit=10, scan_type="ports'; DROP TABLE scans; --")
    assert listed == []

    all_scans = repo.list_scans(limit=10)
    assert len(all_scans) == 1

    assert repo.delete_scan(scan_id) is True
    assert repo.get_scan(scan_id) is None
