#!/usr/bin/env python3
"""Build or validate credential-neutral PACT-MA conformance reports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pact_lab.conformance import (  # noqa: E402
    DEFAULT_PROFILE,
    build_biscuit_origin_report,
    build_dispatch_report,
    build_reference_report,
    load_json,
    unwrap_report,
    validate_report,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--report", type=Path)
    source.add_argument("--build-reference", action="store_true")
    source.add_argument("--build-biscuit-origin", action="store_true")
    source.add_argument("--build-dispatch", action="store_true")
    parser.add_argument(
        "--replay-result",
        type=Path,
        default=ROOT / "results" / "paper" / "replay-crash-model-v1.json",
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-level", action="append", default=[])
    parser.add_argument("--profile-version", type=int, default=1, choices=(1, 2))
    args = parser.parse_args()

    profile = load_json(args.profile)
    if args.build_reference:
        report = build_reference_report(
            args.replay_result.resolve(), profile_version=args.profile_version
        )
    elif args.build_dispatch:
        report = build_dispatch_report(
            args.replay_result.resolve(), profile_version=args.profile_version
        )
    elif args.build_biscuit_origin:
        report = build_biscuit_origin_report(
            ROOT / "research" / "evidence" / "biscuit_collision_result.json"
        )
    elif args.report:
        report = unwrap_report(load_json(args.report))
    else:  # pragma: no cover - enforced by argparse's required source group
        raise AssertionError("conformance source selection was not enforced")
    verdict = validate_report(report, profile, required_levels=tuple(args.require_level) or None)
    result = {"report": report, "verdict": verdict}
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        output = args.output if args.output.is_absolute() else ROOT / args.output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered)
    print(rendered, end="")
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
