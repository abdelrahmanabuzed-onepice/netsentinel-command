"""Module entrypoint for `python -m netsentinel`."""

from __future__ import annotations

from netsentinel.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
