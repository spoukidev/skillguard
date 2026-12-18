"""Allow running `python -m skillguard`."""

from __future__ import annotations

from skillguard.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
