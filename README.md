# NetSentinel Command

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776ab)](https://www.python.org/)
[![FastAPI + SQLite WAL](https://img.shields.io/badge/HUD-FastAPI_WAL-0ea5e9)](netsentinel/templates/index.html)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio-NetSentinel-34d399)](https://abdelrahmanabuzed-onepice.github.io/#netsentinel-command)
[![3-in-1 Starter Kit](https://img.shields.io/badge/Gumroad-3--in--1_Starter_Bundle_%2424-ff90e8?logo=gumroad&logoColor=black)](https://abuzed17.gumroad.com/l/fastapi-obsidian-hud-playwright-qa-starter-bundle)

> **3-in-1 Commercial Starter Bundle:** Get `NetSentinel Command` + `QA Playwright Starter` + `LocalAI Bench Studio` packaged with commercial license & quickstart on **[Gumroad](https://abuzed17.gumroad.com/l/fastapi-obsidian-hud-playwright-qa-starter-bundle)**.

**NetSentinel Command** is a Python 3.9+ Network & Protocol Diagnostics Command Center featuring a dark Obsidian & Gold (`#0f172a` / `#1e293b` / `#d4af37`, `#e2e8f0` text) FastAPI web HUD and CLI, engineered with packaged templates/static assets, SQLite WAL persistence, SSRF + DNS-pinning protection, and strict public IP privacy redaction.

## Screenshots

### Desktop Obsidian HUD (`1280x800`)
![NetSentinel Command Desktop HUD](docs/screenshots/hud_desktop.png)

### Mobile Responsive HUD (`390x844`)
![NetSentinel Command Mobile HUD](docs/screenshots/hud_mobile.png)

## Implemented Capabilities

- **Concurrent TCP Port Scanner & Banner Grabber (`netsentinel.scanner`)**
  - Thread-pool scanning across port lists and ranges (e.g. `22,80,8000-8010`) with explicit per-socket timeouts.
  - Passive greeting capture with non-destructive HTTP `HEAD` fallback on silent ports.
- **TCP Latency & Jitter Prober (`netsentinel.latency`)**
  - Sequential TCP handshake RTT probing reporting `sent`, `received`, `loss_pct`, `min_ms`, `avg_ms`, `max_ms`, `p95_ms`, and consecutive-difference `jitter_ms`.
- **DNS / MX / SPF / DMARC Auditor (`netsentinel.dns_audit`)**
  - Pure RFC 7208 SPF parser (`-all`/`~all`/`?all`/`+all`, DNS lookup counter against the 10-lookup limit) and RFC 7489 DMARC parser (`p=reject|quarantine|none`, `pct`, `rua`, `ruf`).
  - `dnspython` record queries (`A`, `AAAA`, `MX`, `NS`, `TXT`, `_dmarc`) with `socket.getaddrinfo` fallback and dependency-injectable resolver support.
- **SSL/TLS Certificate Inspector (`netsentinel.tls_inspector`)**
  - Inspects certificate `subject`, `issuer`, `subjectAltName` entries, `notBefore`/`notAfter`, `days_remaining`, expiry state, negotiated TLS protocol, cipher suite, and SHA-256 fingerprint.
- **HTTP Security Headers Grader (`netsentinel.http_grader`)**
  - Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy` on a `0–100` (`A+`–`F`) scale, plus server info-disclosure notes.
- **Strict Public IP Privacy Redaction (`netsentinel.privacy`)**
  - Masks external/public IPv4 and IPv6 addresses as `[REDACTED-IP]` across scan outputs, logs, SQLite persistence, and exported reports (`allow_loopback` and `allow_private` opt-in flags available for controlled local diagnostics).
  - Scrubs URL userinfo credentials (`scheme://user:pass@host`) from error/log strings.
- **SQLite WAL Persistence & Exportable Reports (`netsentinel.storage`, `netsentinel.reporter`)**
  - Stores scan history in SQLite configured with `PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`, parameterized `?` queries, and explicit `commit()`/`close()`. Automatically falls back to a user-writable app data path (`%LOCALAPPDATA%/netsentinel-command/netsentinel.sqlite3` on Windows or `~/.local/share/netsentinel-command/netsentinel.sqlite3` on POSIX, overridable via `NETSENTINEL_DB`) when installed from a wheel outside a source tree.
  - Exports standalone dark Obsidian & Gold HTML reports (rendered from packaged `netsentinel/templates/`), sanitized JSON, Markdown, and SARIF 2.1.0 reports.
- **Decoupled FastAPI Web HUD (`netsentinel.web`)**
  - Binds strictly to `127.0.0.1:8470` by default, enabling loopback inspection (`allow_loopback=True`) automatically on loopback binds unless `--block-loopback` is passed, and serving packaged `netsentinel/templates/index.html` and `netsentinel/static/` assets with zero embedded HTML/CSS/JS inside Python code.
  - Exposes all diagnostic tabs in the Obsidian HUD: **Ports**, **Latency**, **DNS/SPF** (with custom DKIM selector CSV input), **TLS**, **HTTP**, and one-click **Full Sweep** (`POST /api/scan/full`) with unified HTML/JSON/Markdown/SARIF report export.

## Quickstart

```bash
# Install package + CLI entrypoint (`netsentinel`)
pip install .

# Or install editable with test dependencies (pytest + playwright)
pip install -e ".[dev]"
# Optional E2E Chromium driver:
playwright install chromium

# Or install runtime requirements directly from source checkout
pip install -r requirements.txt
```

### Launch the Obsidian Web HUD (bound to `127.0.0.1`)

```bash
# Via CLI entrypoint or module (loopback inspection enabled automatically on 127.0.0.1; pass --block-loopback to opt out)
python -m netsentinel serve --host 127.0.0.1 --port 8470
# On Windows, you can also run START_NETSENTINEL.bat
```

### CLI Usage

```bash
python -m netsentinel ports 127.0.0.1 --ports 22,80,443,8080 --allow-loopback --json
python -m netsentinel latency 127.0.0.1 --port 8080 --count 5 --allow-loopback --json
python -m netsentinel dns example.com --dkim-selectors selector1,google --json
python -m netsentinel tls example.com --port 443 --json
python -m netsentinel http https://example.com --json
python -m netsentinel sweep 127.0.0.1 --ports 80,443 --allow-loopback --export-html report.html --export-json report.json --export-md report.md --export-sarif report.sarif.json
python -m netsentinel history --limit 20 --allow-loopback --json
```

> Use `--allow-private` when scanning RFC1918/private LAN hosts from CLI subcommands (`ports`, `latency`, `dns`, `tls`, `http`, `sweep`, `history`). Omit `--json` for concise human-readable summaries. Network/operational failures now exit with status code `1` (validation errors exit with `2`).

## What Was Fixed (Audit Remediation)

- **Wheel Packaging & Writable DB Fallback**: Moved `templates/` and `static/` inside `netsentinel/` with explicit `[tool.setuptools.package-data]` in `pyproject.toml`, and routed default SQLite storage outside `site-packages` / wheel target directories to `%LOCALAPPDATA%/netsentinel-command` (or `~/.local/share/netsentinel-command`) when not running from a source checkout.
- **Loopback Defaults, CLI Exit Codes & Flag Wiring**: Enabled `allow_loopback=True` by default when `serve` binds loopback (`--block-loopback` opts out), fixed `README.md` `sweep` CLI example, wired `--allow-private` across CLI + web models, added `--allow-loopback` and `--allow-private` to `history`, honored `--json` vs human summary formatting, and propagated network failures to exit code `1`.
- **SSRF DNS-Rebinding Pinning & Bounds**: Added `validate_and_pin_ssrf_target()` and pinned resolved IPs in `scanner.py`, `latency.py`, `tls_inspector.py` (with `server_hostname`), and `http_grader.py` (with `sni_hostname`, `Host`, and hop-by-hop redirect validation), plus an aggregate `10,000`-port scan ceiling and ANSI/control-char banner scrubbing.
- **HUD Parity & Tooling**: Exposed custom DKIM selectors and Markdown/SARIF exports in the Obsidian HUD, updated `START_NETSENTINEL.bat` for Python 3.9+ / 3.12 compatibility, and cleaned `requirements.txt` / `.github/workflows/ci.yml`.

## Offline Test Suite Scope

All tests under `tests/` run **100% offline** using `127.0.0.1` loopback TCP/HTTP server fixtures, temporary SQLite databases, and mocked DNS/TLS providers:

- `tests/test_privacy.py`: Public IPv4/IPv6 redaction, `127.0.0.1`/RFC1918 flag gating, URL credential scrubbing, recursive sanitization.
- `tests/test_scanner.py`: Port spec parsing, concurrent loopback port scan, immediate banner capture, HTTP `HEAD` banner grab, closed port handling, public IP redaction in banners.
- `tests/test_latency.py`: RTT math (`min`, `avg`, `max`, `p95`, `jitter`), loopback TCP probes, closed-port loss accounting.
- `tests/test_dns_audit.py`: SPF/DMARC parser edge cases (`-all`, `+all`, >10 lookups, `p=reject`, `p=none`), mocked `dnspython` lookup with IP redaction.
- `tests/test_tls_inspector.py`: Certificate subject/issuer/SAN/expiry parsing, expired vs valid vs expiring-soon detection, SAN IP redaction, and optional live loopback TLS handshake when `cryptography` is installed.
- `tests/test_http_grader.py`: Security header grading (`A+` through `F`), permissive CSP/HSTS penalties, live loopback HTTP server audit.
- `tests/test_storage.py`: SQLite `WAL` mode & `busy_timeout=5000` verification, CRUD, parameterized SQL injection resistance, IP redaction on persistence.
- `tests/test_reporter.py`: Sanitized JSON export, standalone dark Obsidian & Gold (`#0f172a`, `#d4af37`) HTML export, XSS escaping.
- `tests/test_web.py`: FastAPI `TestClient` coverage for HUD `/`, `/api/health`, scan/audit endpoints, SQLite persistence, and HTML/JSON export routes.
- `tests/test_ui_playwright.py`: Real headless Playwright Chromium E2E tests against an ephemeral `127.0.0.1` `uvicorn` HUD server and local TCP/HTTP fixtures (automatically skipped via `pytest.importorskip` when Playwright is absent).
- `tests/test_cli.py`: CLI subcommands (`ports`, `latency`, `sweep`, `history`) against loopback fixtures.

```bash
python -m pytest -v
```

## Author

**Abdelrahman Abouzed**
- GitHub Profile: [Abdelrahman Abouzed (`@abdelrahmanabuzed-onepice`)](https://github.com/abdelrahmanabuzed-onepice)
- Engineering Portfolio: [NetSentinel Command Overview](https://abdelrahmanabuzed-onepice.github.io/#netsentinel-command)
- Related Tools: [Network Intelligence Suite](https://github.com/abdelrahmanabuzed-onepice/network-intel-suite) • [Network Protocol Auditor](https://github.com/abdelrahmanabuzed-onepice/network-protocol-auditor)
- LinkedIn: [Abdelrahman Abouzed on LinkedIn](https://www.linkedin.com/in/abdelrahman-abouzed/)

**بالعربية:** مركز فحص الشبكات والبروتوكولات بواجهة **FastAPI Obsidian** لفحص المنافذ، زمن الاستجابة، سجلات البريد (**SPF/DMARC/DKIM/MTA-STS**)، شهادات **TLS** وكشف وكلاء الفحص المحليين مع تقارير **SARIF/HTML** منقحة.
