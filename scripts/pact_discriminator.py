#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from src.pact.discriminator import ARMS, ATTACKS, run_discriminator


def _table(result: dict) -> str:
    lookup = {(row["arm"], row["attack"]): row["decision"] for row in result["rows"]}
    width = max(len(arm) for arm in ARMS) + 2
    columns = [max(len(case), *(len(lookup[(arm, case)]) for arm in ARMS)) + 2 for case in ATTACKS]
    header = "arm".ljust(width) + "".join(case.ljust(size) for case, size in zip(ATTACKS, columns))
    lines = [header, "-" * len(header)]
    for arm in ARMS:
        lines.append(
            arm.ljust(width)
            + "".join(lookup[(arm, case)].ljust(size) for case, size in zip(ATTACKS, columns))
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the PACT-MA Gate A C5 discriminating experiment"
    )
    parser.add_argument("--output", type=Path, help="also write the JSON result to this path")
    parser.add_argument(
        "--json", action="store_true", help="print JSON instead of the decision table"
    )
    arguments = parser.parse_args()

    result = run_discriminator()
    rendered = json.dumps(result, indent=2)
    if arguments.json:
        print(rendered)
    else:
        print(_table(result))
        print()
        for name, passed in result["checks"].items():
            print(f"{'PASS' if passed else 'FAIL'}  {name}")
        print()
        print(f"gate_a_c5_supported: {result['gate_a_c5_supported']}")
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if result["gate_a_c5_supported"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
