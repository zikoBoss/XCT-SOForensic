#!/usr/bin/env python3
"""XCT SOForensic — CLI entry point (run: python3 xct-soforensic.py <lib.so>)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from soforensic.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
