"""Centralized configuration and theme constants for NetSentinel Command."""

from __future__ import annotations

import os
from pathlib import Path

PKG_DIR: Path = Path(__file__).resolve().parent
BASE_DIR: Path = PKG_DIR.parent
TEMPLATES_DIR: Path = (PKG_DIR / "templates") if (PKG_DIR / "templates").is_dir() else (BASE_DIR / "templates")
FRAGMENTS_DIR: Path = TEMPLATES_DIR / "fragments"
STATIC_DIR: Path = (PKG_DIR / "static") if (PKG_DIR / "static").is_dir() else (BASE_DIR / "static")
if (
    (BASE_DIR / "pyproject.toml").is_file()
    and "site-packages" not in BASE_DIR.parts
    and "dist-packages" not in BASE_DIR.parts
):
    DEFAULT_DATA_DIR: Path = BASE_DIR / "data"
else:
    _user_base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / ".local" / "share"))
    DEFAULT_DATA_DIR = _user_base / "netsentinel-command"
DEFAULT_DB_PATH: Path = Path(
    os.environ.get("NETSENTINEL_DB", str(DEFAULT_DATA_DIR / "netsentinel.sqlite3"))
)

DEFAULT_HOST: str = "127.0.0.1"
DEFAULT_PORT: int = 8470

DEFAULT_SCAN_PORTS: tuple[int, ...] = (
    21,
    22,
    25,
    53,
    80,
    110,
    143,
    443,
    465,
    587,
    993,
    995,
    3306,
    3389,
    5432,
    6379,
    8080,
    8443,
)

DEFAULT_PORT_TIMEOUT: float = 2.5
DEFAULT_MAX_WORKERS: int = 32
DEFAULT_BANNER_BYTES: int = 1024

DEFAULT_LATENCY_COUNT: int = 5
DEFAULT_LATENCY_TIMEOUT: float = 2.0
DEFAULT_LATENCY_INTERVAL: float = 0.05

DEFAULT_DNS_TIMEOUT: float = 3.0
DEFAULT_TLS_TIMEOUT: float = 4.0
DEFAULT_HTTP_TIMEOUT: float = 4.0

SQLITE_BUSY_TIMEOUT_MS: int = 5000

OBSIDIAN_PALETTE: dict[str, str] = {
    "bg_primary": "#0f172a",
    "bg_surface": "#1e293b",
    "accent_gold": "#d4af37",
    "text_primary": "#e2e8f0",
    "text_muted": "#94a3b8",
    "status_ok": "#22c55e",
    "status_warn": "#f59e0b",
    "status_fail": "#ef4444",
}

REDACTED_IP_TOKEN: str = "[REDACTED-IP]"
