#!/usr/bin/env python3
"""Run the saturating adversary sweep and its negative controls."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from src.pact.adversary import run_adversary_experiment


def _report(result: dict) -> str:
    totals = result["totals"]
    lines = [
        f"cases                {totals['cases']}",
        f"legitimate           {totals['legitimate']}",
        f"adversarial          {totals['adversarial']}",
        f"authorized           {totals['authorized']}",
        f"effects applied      {totals['effects_applied']}",
        f"store effect rows    {totals['store_effect_count']}",
        f"disagreements        {totals['disagreements']}",
        "",
        "refusal reason for each single-violation attack",
    ]
    labels = [
        (f"{row['dimension']}={row['variant']}", row["code"])
        for row in result["single_violation_codes"]
    ]
    width = max(len(label) for label, _ in labels)
    for label, code in labels:
        lines.append(f"  {label.ljust(width)}  {code}")
    lines += ["", "negative controls: what each removed check was holding back"]
    for name, row in result["ablations"].items():
        admitted = ", ".join(row["admitted_attack_variants"]) or "nothing"
        lines.append(f"  {name.ljust(30)} authorized {row['authorized']:>3}   admits {admitted}")
    lines += ["", f"passed: {result['passed']}"]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="also write the JSON result to this path")
    parser.add_argument("--json", action="store_true", help="print JSON instead of the report")
    arguments = parser.parse_args()

    result = run_adversary_experiment()
    rendered = json.dumps(result, indent=2)
    print(rendered if arguments.json else _report(result))
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
