"""Convenience entry point to run the GRC Access Auditor without installing the package."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from grc_access_auditor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
