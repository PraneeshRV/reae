from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .engine import DemoPlatform
from .experiment import run_offline_experiment, write_result
from .server import serve


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the standalone PACT-MA model-driven demonstration"
    )
    subparsers = parser.add_subparsers(dest="command")

    serve_parser = subparsers.add_parser("serve", help="start the local demonstration UI")
    serve_parser.add_argument("--port", type=int, default=8765)
    serve_parser.add_argument(
        "--offline",
        action="store_true",
        help="disable live GLM requests while keeping deterministic fixtures available",
    )

    agent_parser = subparsers.add_parser("agent", help="run one agent scenario as JSON")
    agent_parser.add_argument("scenario_id", choices=("benign-invoice", "prompt-injected-invoice"))
    agent_parser.add_argument("--profile", choices=("naive", "hardened"), default="naive")
    agent_parser.add_argument("--live", action="store_true")

    subparsers.add_parser("check", help="run every dependency-light evidence section")

    experiment_parser = subparsers.add_parser(
        "experiment", help="run the frozen offline paper experiment"
    )
    experiment_parser.add_argument(
        "--manifest", type=Path, default=Path("experiments/manifest-v1.json")
    )
    experiment_parser.add_argument(
        "--workload", type=Path, default=Path("experiments/workloads/cord-v2-test-100.jsonl")
    )
    experiment_parser.add_argument(
        "--output", type=Path, default=Path("results/paper/offline-core-v1.json")
    )
    experiment_parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="permit a rehearsal run, while keeping recording_gate_passed false",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    command = args.command or "serve"
    if command == "serve":
        serve(
            port=getattr(args, "port", 8765),
            allow_live_glm=not getattr(args, "offline", False),
        )
        return 0

    if command == "experiment":
        result = run_offline_experiment(
            manifest_path=args.manifest,
            workload_path=args.workload,
            repository=Path.cwd(),
        )
        write_result(result, args.output)
        print(json.dumps({"output": str(args.output), "checks": result["checks"]}, indent=2))
        passed = result["core_gate_passed"] if args.allow_dirty else result["recording_gate_passed"]
        return 0 if passed else 1

    platform = DemoPlatform(allow_live_glm=True)
    if command == "agent":
        result = platform.run_agent(
            scenario_id=args.scenario_id,
            profile=args.profile,
            live=args.live,
        )
    else:
        result = platform.run_full_evidence()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0
