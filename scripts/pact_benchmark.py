#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from src.pact.demo import benchmark_guide_slice
from src.pact_lab.experiment import _git_state


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark the PACT-MA v0 guide slice")
    parser.add_argument("--iterations", type=int, default=250)
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()

    result = benchmark_guide_slice(iterations=arguments.iterations)
    # Record the code the numbers came from, so a stored result can be traced to a commit.
    result["repository"] = _git_state(REPOSITORY_ROOT)
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
