#!/usr/bin/env python3
"""Run the PACT-MA TLA+ replay models and emit a compact evidence bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pact.replay_model import explore_crash_retries  # noqa: E402

SPEC = ROOT / "models" / "ReplayEffect.tla"
SAFE_CONFIG = ROOT / "models" / "ReplayEffectSafe.cfg"
BROKEN_CONFIG = ROOT / "models" / "ReplayEffectBroken.cfg"
CRASH_BROKEN_CONFIG = ROOT / "models" / "ReplayEffectCrashBroken.cfg"

VERSION_RE = re.compile(r"^TLC2 Version (?P<version>.+)$", re.MULTILINE)
STATES_RE = re.compile(r"(?P<generated>\d+) states generated, (?P<distinct>\d+) distinct states")
DEPTH_RE = re.compile(r"depth of the complete state graph search is (?P<depth>\d+)")
STATE_RE = re.compile(
    r"State (?P<number>\d+): <(?P<action>[^>]+)>\n"
    r"/\\ effects = (?P<effects>\d+)\n"
    r"/\\ crashes = (?P<crashes>.+)\n"
    r"/\\ pc = (?P<pc>.+)\n"
    r"/\\ completion = (?P<completion>TRUE|FALSE)"
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_tlc(jar: Path, config: Path) -> subprocess.CompletedProcess[str]:
    with TemporaryDirectory(prefix="pact-tlc-") as temporary:
        return subprocess.run(
            [
                "java",
                "-XX:+UseParallelGC",
                "-jar",
                str(jar),
                "-cleanup",
                "-noGenerateSpecTE",
                "-metadir",
                temporary,
                "-config",
                str(config),
                str(SPEC),
            ],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=120,
        )


def _summary(run: subprocess.CompletedProcess[str]) -> dict[str, object]:
    version = VERSION_RE.search(run.stdout)
    states = STATES_RE.search(run.stdout)
    depth = DEPTH_RE.search(run.stdout)
    if not version or not states or not depth:
        raise RuntimeError(f"unrecognized TLC output (exit {run.returncode})\n{run.stdout}")
    return {
        "exit_code": run.returncode,
        "tlc_version": version.group("version"),
        "states_generated": int(states.group("generated")),
        "distinct_states": int(states.group("distinct")),
        "graph_depth": int(depth.group("depth")),
    }


def check(jar: Path) -> dict[str, object]:
    safe = _run_tlc(jar, SAFE_CONFIG)
    broken = _run_tlc(jar, BROKEN_CONFIG)
    crash_broken = _run_tlc(jar, CRASH_BROKEN_CONFIG)
    safe_summary = _summary(safe)
    broken_summary = _summary(broken)
    crash_broken_summary = _summary(crash_broken)
    safe_passed = safe.returncode == 0 and "No error has been found" in safe.stdout
    broken_failed_as_expected = (
        broken.returncode != 0 and "Invariant AtMostOneEffect is violated" in broken.stdout
    )
    crash_broken_failed_as_expected = (
        crash_broken.returncode != 0
        and "Invariant AtMostOneEffect is violated" in crash_broken.stdout
    )

    def parse_trace(output: str) -> list[dict[str, object]]:
        return [
            {
                "state": int(match.group("number")),
                "action": match.group("action"),
                "effects": int(match.group("effects")),
                "completion_recorded": match.group("completion") == "TRUE",
            }
            for match in STATE_RE.finditer(output)
        ]

    trace = parse_trace(broken.stdout)
    if not trace:
        raise RuntimeError("broken TLC run did not expose a counterexample trace")
    final_effects = trace[-1]["effects"]
    if not isinstance(final_effects, int) or final_effects <= 1:
        raise RuntimeError("broken TLC run did not expose the duplicate-effect trace")
    crash_trace = parse_trace(crash_broken.stdout)
    if not crash_trace or not any("Crash" in str(state["action"]) for state in crash_trace):
        raise RuntimeError("crash-broken TLC run did not expose a crash/retry counterexample")
    crash_final_effects = crash_trace[-1]["effects"]
    if not isinstance(crash_final_effects, int) or crash_final_effects <= 1:
        raise RuntimeError("crash-broken TLC run did not expose a duplicate effect")

    executable_safe = explore_crash_retries(protocol="atomic-effect-record")
    executable_broken = explore_crash_retries(protocol="effect-before-record")
    cross_check_passed = (
        executable_safe.max_effects == 1
        and executable_safe.duplicate_counterexample is None
        and executable_broken.max_effects > 1
        and executable_broken.duplicate_counterexample is not None
        and executable_broken.crash_duplicate_counterexample is not None
    )
    passed = (
        safe_passed
        and broken_failed_as_expected
        and crash_broken_failed_as_expected
        and cross_check_passed
    )
    return {
        "schema_version": "pact-ma.replay-crash-model.v1",
        "claim": (
            "one request produces at most one effect when the completion record and local "
            "effect commit atomically; this is not a remote exactly-once claim"
        ),
        "scope": {
            "workers_safe_and_concurrent_broken": 2,
            "workers_crash_broken": 1,
            "crashes_per_worker": 1,
            "effect_boundary": "one transactional resource",
            "excluded": [
                "remote effects outside the transaction",
                "network partitions across independent effect stores",
                "liveness and exactly-once completion",
            ],
        },
        "tool": {
            "jar_sha256": sha256(jar),
            "tlc_version": safe_summary["tlc_version"],
        },
        "artifacts": {
            str(path.relative_to(ROOT)): sha256(path)
            for path in (SPEC, SAFE_CONFIG, BROKEN_CONFIG, CRASH_BROKEN_CONFIG)
        },
        "tla": {
            "safe": {**safe_summary, "passed": safe_passed},
            "broken": {
                **broken_summary,
                "failed_as_expected": broken_failed_as_expected,
                "violated_invariant": "AtMostOneEffect",
                "counterexample": trace,
            },
            "crash_broken": {
                **crash_broken_summary,
                "failed_as_expected": crash_broken_failed_as_expected,
                "violated_invariant": "AtMostOneEffect",
                "counterexample": crash_trace,
            },
        },
        "executable_cross_check": {
            "safe_states": executable_safe.states_explored,
            "safe_max_effects": executable_safe.max_effects,
            "crash_before_commit_witness": executable_safe.crash_before_commit_witness,
            "crash_after_commit_witness": executable_safe.crash_after_commit_witness,
            "broken_states": executable_broken.states_explored,
            "broken_max_effects": executable_broken.max_effects,
            "broken_counterexample": executable_broken.duplicate_counterexample,
            "broken_crash_counterexample": executable_broken.crash_duplicate_counterexample,
            "passed": cross_check_passed,
        },
        "passed": passed,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--jar", type=Path, required=True, help="pinned tla2tools.jar")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = check(args.jar.resolve())
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        output = args.output if args.output.is_absolute() else ROOT / args.output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered)
    print(rendered, end="")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
