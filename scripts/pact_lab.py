#!/usr/bin/env python3
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from src.pact_lab.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
