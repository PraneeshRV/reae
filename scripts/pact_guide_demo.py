#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from src.pact.demo import run_guide_demo


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the PACT-MA guide evidence matrix")
    parser.add_argument("--output", type=Path, help="also write the JSON result to this path")
    arguments = parser.parse_args()

    result = run_guide_demo()
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
