# Changelog

## [1.0.1] - 2026-12-20

### Fixed
- **Wheel Packaging & Writable Storage**: Moved `templates/` and `static/` into `netsentinel/` with `[tool.setuptools.package-data]` declarations so isolated wheel installs serve `/` (`200`) and `/static/*` (`200`) from any working directory; added user-writable `%LOCALAPPDATA%/netsentinel-command` (POSIX `~/.local/share/netsentinel-command`) default DB fallback outside source trees.
- **Serve & CLI Ergonomics**: Enabled `allow_loopback=True` automatically when `serve` binds loopback addresses (opt-out via `--block-loopback`), fixed `--json` vs human summary formatting, propagated network/runtime scan errors to exit code `1`, wired `--allow-private` across CLI subcommands and web request models, and added `--allow-loopback`/`--allow-private` flags to `history`.
- **SSRF & Scanner Hardening**: Added `validate_and_pin_ssrf_target()` with DNS-rebinding pinning across `scanner.py`, `latency.py`, `tls_inspector.py`, and `http_grader.py` (including hop-by-hop redirect validation), capped aggregate parsed port count at `10,000`, scrubbed ANSI/control chars from captured banners, and logged debug context on DER parse errors.
- **Web HUD & Tooling**: Added custom `dkim_selectors` input and Markdown/SARIF export controls in `netsentinel/templates/index.html` and `netsentinel/static/js/app.js`; updated `START_NETSENTINEL.bat`, `.github/workflows/ci.yml`, `pyproject.toml`, `requirements.txt`, and `README.md` with desktop & mobile HUD screenshots.
