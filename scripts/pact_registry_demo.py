#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from src.pact.demo import run_registry_demo


def _table(result: dict) -> str:
    lines = [
        f"{'case':<34}{'decision':<30}{'effects':<8}",
        "-" * 72,
    ]
    for case in result["cases"]:
        effects = str(case.get("effect_count", "-"))
        lines.append(f"{case['case']:<34}{case['decision']:<30}{effects:<8}")
    lines.append("")
    for name, passed in result["checks"].items():
        lines.append(f"{'PASS' if passed else 'FAIL'}  {name}")
    lines.append("")
    lines.append(f"assumption_p_slice_supported: {result['assumption_p_slice_supported']}")
    lines.append(f"non-claim: {result['non_claim']}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the PACT-MA signed entitlement registry experiment"
    )
    parser.add_argument("--output", type=Path, help="also write the JSON result to this path")
    parser.add_argument(
        "--json", action="store_true", help="print JSON instead of the decision table"
    )
    arguments = parser.parse_args()

    result = run_registry_demo()
    if arguments.json:
        print(json.dumps(result, indent=2))
    else:
        print(_table(result))
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0 if result["assumption_p_slice_supported"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
