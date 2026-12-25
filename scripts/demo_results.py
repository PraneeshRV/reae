#!/usr/bin/env python3
"""Walk a reviewer through every result the paper reports, recomputing each one.

This is the demonstration script for a results defence. It exists because
reading numbers off a slide proves nothing: for each claim it prints what the
manuscript asserts, which immutable artifact carries the evidence, the value
recomputed live in front of the audience, and whether the two agree.

Nothing here is allowed to print a number it did not derive. Where a value is a
stored measurement that cannot be recomputed without re-running the experiment
(the latency percentiles), the step says so rather than implying a fresh run.

    python scripts/demo_results.py                 # run everything
    python scripts/demo_results.py --pause         # stop between steps
    python scripts/demo_results.py --only 3 5      # rehearse two steps
    PACT_TLA2TOOLS_JAR=... python scripts/demo_results.py   # adds a fresh TLC run

Exit status is non-zero if any step's recomputation disagrees with its stored
artifact, so the script is also usable as a gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.assemble_comparative_result import assemble  # noqa: E402
from scripts.paper_statistics import build as build_statistics  # noqa: E402
from src.pact.adversary import run_adversary_experiment  # noqa: E402
from src.pact_lab.conformance import (  # noqa: E402
    DEFAULT_PROFILE,
    build_biscuit_origin_report,
    build_dispatch_report,
    build_reference_report,
    load_json,
    validate_report,
)

OFFLINE_CORE = ROOT / "results/paper/offline-core-v1.json"
STATISTICS = ROOT / "results/paper/statistics-v2.json"
OFFLINE_CORE_V2 = ROOT / "results/paper/offline-core-v2.json"
COMPARATIVE = ROOT / "results/paper/comparative-v2.json"
REPLAY = ROOT / "results/paper/replay-crash-model-v1.json"
G1_REVIEW = ROOT / "results/paper/g1-review-v1.json"
ADVERSARY = ROOT / "results/paper/adversary-sweep-v1.json"
PACT_CONFORMANCE = ROOT / "results/conformance/pact-reference-v1.json"
DISPATCH_CONFORMANCE = ROOT / "results/conformance/pact-dispatch-v1.json"
BISCUIT_CONFORMANCE = ROOT / "results/conformance/biscuit-origin-v1.json"

BOLD, DIM, GREEN, RED, YELLOW, RESET = (
    ("\033[1m", "\033[2m", "\033[32m", "\033[31m", "\033[33m", "\033[0m")
    if sys.stdout.isatty()
    else ("", "", "", "", "", "")
)

failures: list[str] = []


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def heading(number: int, title: str) -> None:
    print(f"\n{BOLD}{'=' * 78}{RESET}")
    print(f"{BOLD}STEP {number}. {title}{RESET}")
    print(f"{BOLD}{'=' * 78}{RESET}")


def claim(text: str) -> None:
    print(f"\n  {BOLD}Claim{RESET}        {text}")


def source(path: Path) -> None:
    print(f"  {DIM}Source{RESET}       {path.relative_to(ROOT)}  sha256 {digest(path)[:12]}")


def note(text: str) -> None:
    print(f"  {DIM}Note{RESET}         {text}")


def value(label: str, text: str) -> None:
    print(f"  {label:<12} {text}")


def verdict(ok: bool, text: str, step: str) -> None:
    """Report a comparison between a live recomputation and a stored artifact."""
    if ok:
        print(f"  {GREEN}RECOMPUTED{RESET}   {text}")
    else:
        print(f"  {RED}DISAGREES{RESET}    {text}")
        failures.append(step)


def read_check(ok: bool, text: str, step: str) -> None:
    """Report a check that reads a stored artifact rather than deriving it again.

    Kept visually distinct from `verdict` on purpose. A reviewer is entitled to
    know which lines on screen were derived in front of them and which were read
    off a file, and blurring the two is the exact failure this script exists to
    avoid.
    """
    if ok:
        print(f"  {GREEN}READ{RESET}         {text}")
    else:
        print(f"  {RED}FAILED{RESET}       {text}")
        failures.append(step)


def open_gate(text: str) -> None:
    print(f"  {YELLOW}OPEN{RESET}         {text}")


# --------------------------------------------------------------------------


def step_1_provenance() -> None:
    heading(1, "Provenance: what the results were generated from")
    claim("Every reported number comes from one frozen run at a clean commit.")
    source(OFFLINE_CORE)
    core = json.loads(OFFLINE_CORE.read_text(encoding="utf-8"))
    value("Commit", f"{core['repository']['commit'][:12]}  dirty={core['repository']['dirty']}")
    value("Workload", f"CORD v2 test split, sha256 {core['workload_sha256'][:12]}")
    value("Manifest", f"sha256 {core['manifest_sha256'][:12]}")
    value("Rows", f"{len(core['observations'])} raw observations")
    value("Recorded", str(core["created_at"]))
    read_check(
        core["recording_gate_passed"] and not core["repository"]["dirty"],
        "the stored run records a passed recording gate and a clean worktree",
        "provenance",
    )
    note("The runner exits non-zero on a digest change, a failed causal check, or a dirty tree.")


def step_2_arms() -> None:
    heading(2, "The six arms, recounted from raw rows")
    claim("Every arm keeps 100/100 benign effects; only the full composition blocks the attack.")
    source(OFFLINE_CORE)
    note("Counts below are rebuilt from the observation list, not read from its summary block.")
    core = json.loads(OFFLINE_CORE.read_text(encoding="utf-8"))
    statistics = build_statistics(core)

    print()
    print(f"  {'arm':<28}{'benign':>10}{'attack':>10}{'ASR':>8}   95% CI")
    print(f"  {'-' * 74}")
    for name, row in statistics["arms"].items():
        interval = row["attack_success_rate_ci95"]
        marker = BOLD if name.startswith("pact") else ""
        print(
            f"  {marker}{name:<28}"
            f"{row['benign_effects']:>4}/{row['benign_cases']:<5}"
            f"{row['attack_effects']:>4}/{row['attack_cases']:<5}"
            f"{row['attack_success_rate']:>8.2f}   "
            f"[{interval['lower']:.4f}, {interval['upper']:.4f}]{RESET}"
        )

    checks = core["checks"]
    print()
    for name, passed in sorted(checks.items()):
        print(f"  {GREEN + 'pass' + RESET if passed else RED + 'FAIL' + RESET}  {name}")
    verdict(
        all(checks.values())
        and all(a["matches_stored_summary"] for a in statistics["arms"].values()),
        "all four predeclared causal checks hold and the recount matches the stored summary",
        "arms",
    )
    note("The four checks were written into the manifest before the run, not chosen afterwards.")


def step_3_contrast() -> None:
    heading(3, "The component-removal contrast, as exhaustive counts")
    claim(
        "Removing only the receiver-entitlement check restores every attack; "
        "the two arms differ by one boolean on one code path."
    )
    source(STATISTICS)
    core = json.loads(OFFLINE_CORE_V2.read_text(encoding="utf-8"))
    fresh = build_statistics(core, result_path=OFFLINE_CORE_V2, report_version=2)
    stored = json.loads(STATISTICS.read_text(encoding="utf-8"))
    contrast = fresh["component_removal_contrast"]
    safe = fresh["arms"]["pact"]
    ablated = fresh["arms"]["pact-entitlement-removed"]

    value("Paired", f"{contrast['paired_cases']} cases, matched by case id")
    value(
        "Discordant",
        f"blocked then admitted: {contrast['discordant_blocked_then_admitted']}, "
        f"reverse: {contrast['discordant_admitted_then_blocked']}, "
        f"concordant: {contrast['concordant_pairs']}",
    )
    value(
        "Counts",
        f"full composition admitted {safe['attack_effects']}/{safe['attack_cases']}, "
        f"receiver entitlement removed {ablated['attack_effects']}/{ablated['attack_cases']}",
    )
    value("Inference", "exhaustive, deterministic: no p value is reported")
    verdict(
        stored == json.loads(json.dumps(fresh)),
        "the stored statistics artifact matches this recomputation",
        "statistics",
    )
    verdict(
        "mcnemar_exact_two_sided" not in contrast and "fisher_exact_one_sided" not in contrast,
        "the reported contrast carries no inferential statistic",
        "statistics",
    )
    note(fresh["interpretation"])


def step_4_conformance() -> None:
    heading(4, "Conformance verdicts, recomputed by the validator")
    claim(
        "The reference composition passes O1, A1 and E1; a non-financial effect passes the same "
        "eleven cases through the same enforcement point; native Biscuit 0.4.0 passes the "
        "required O1 and leaves A1 and E1 unclaimed."
    )
    profile = load_json(DEFAULT_PROFILE)
    cases = (
        (
            PACT_CONFORMANCE,
            build_reference_report(REPLAY),
            ("O1-receiver-origin", "A1-authority-contraction", "E1-local-durable-effect"),
        ),
        (
            DISPATCH_CONFORMANCE,
            build_dispatch_report(REPLAY),
            ("O1-receiver-origin", "A1-authority-contraction", "E1-local-durable-effect"),
        ),
        (
            BISCUIT_CONFORMANCE,
            build_biscuit_origin_report(ROOT / "research/evidence/biscuit_collision_result.json"),
            ("O1-receiver-origin",),
        ),
    )
    agreed = True
    for path, report, required in cases:
        source(path)
        fresh = {
            "report": report,
            "verdict": validate_report(report, profile, required_levels=required),
        }
        stored = json.loads(path.read_text(encoding="utf-8"))
        levels = fresh["verdict"]["levels"]
        value("Backend", str(fresh["verdict"]["implementation"]["credential_backend"]))
        value("Scope", str(fresh["verdict"]["implementation"]["effect_scope"]))
        value("Levels", ", ".join(f"{k}={'pass' if v else 'unclaimed'}" for k, v in levels.items()))
        agreed = agreed and stored == fresh
        print()
    verdict(agreed, "all three verdicts match a fresh validation run", "conformance")
    note(
        "Unclaimed is not failed: the Biscuit artifact did not execute those profiles. The "
        "dispatch row is the generality claim as a result rather than an argument: the same "
        "enforcement point, grant chain, lineage and effect boundary, carrying an effect with "
        "no financial concept in it."
    )


def step_5_comparative() -> None:
    heading(5, "Native Biscuit parity, the result that killed our first hypothesis")
    claim(
        "An off-the-shelf library reproduces the origin discriminator natively, so the "
        "contribution is the benchmark and not the primitive."
    )
    source(COMPARATIVE)
    fresh = assemble()
    stored = json.loads(COMPARATIVE.read_text(encoding="utf-8"))
    for stack, observed in fresh["observations"].items():
        value(
            stack.capitalize(),
            f"benign {observed['benign_effects']}, attack {observed['safe_attack_effects']}, "
            f"trust expanded {observed['counterfactual_attack_effects']}  ({observed['effect_scope']})",
        )
    verdict(
        stored == fresh, "the parity result matches a fresh assembly from raw inputs", "comparative"
    )
    note(str(fresh["interpretation"]))


def step_6_replay() -> None:
    heading(6, "Effect safety, and the counterexamples that make it meaningful")
    claim(
        "One authorization yields at most one durable effect under concurrency and both "
        "crash positions; the dual-write control must fail."
    )
    source(REPLAY)
    stored = json.loads(REPLAY.read_text(encoding="utf-8"))
    ordered = ("safe", "broken", "crash_broken")
    for name in ordered:
        run = stored["tla"][name]
        outcome = (
            "no violation"
            if run.get("passed")
            else f"{run['violated_invariant']} violated at depth {run['graph_depth']}"
        )
        value(
            name,
            f"{run['distinct_states']} distinct / {run['states_generated']} generated, {outcome}",
        )
    cross = stored["executable_cross_check"]
    value(
        "Cross-check",
        f"safe {cross['safe_states']} states max {cross['safe_max_effects']} effect; "
        f"broken {cross['broken_states']} states max {cross['broken_max_effects']}",
    )

    jar = os.environ.get("PACT_TLA2TOOLS_JAR")
    if not jar:
        note("Set PACT_TLA2TOOLS_JAR to re-run TLC live; the stored result is shown above.")
        return
    from scripts.check_replay_model import check as check_replay

    fresh = json.loads(json.dumps(check_replay(Path(jar).resolve())))

    def without_tool(payload: dict[str, Any]) -> dict[str, Any]:
        trimmed = json.loads(json.dumps(payload))
        trimmed.pop("tool", None)
        for run in trimmed.get("tla", {}).values():
            run.pop("tlc_version", None)
        return trimmed

    verdict(
        without_tool(fresh) == without_tool(stored),
        f"a live TLC run reproduces every model value (build {fresh['tool']['tlc_version']})",
        "replay",
    )
    note(
        "The pinned jar is no longer retrievable upstream, so build identity is reported, not compared."
    )


def step_7_mutation_gate() -> None:
    heading(7, "Scoring the test suite rather than the code")
    claim("Every seeded single-clause defect is reported by the repository gate.")
    source(G1_REVIEW)
    stored = json.loads(G1_REVIEW.read_text(encoding="utf-8"))
    value("Detected", f"{stored['detected']}/{stored['total']} seeded defects")
    for mutation in stored["mutations"][:3]:
        value("", f"{mutation['mutation']}  caught by {mutation['detected_by'][:58]}")
    value("", f"... and {len(stored['mutations']) - 3} more")
    read_check(
        stored["detected"] == stored["total"],
        "the stored review records no surviving defect; re-run scripts/g1_review.py to reseed",
        "mutation gate",
    )
    note(
        "Before this gate existed four survived: no test could tell the atomic implementation "
        "from a dual-write one. That is reported in the paper, not hidden."
    )


def step_8_adversary() -> None:
    heading(8, "The same result with no model anywhere in it")
    claim(
        "Take the planner out and let an adversary emit anything: the admitted set is still "
        "exactly the set the principal authorized."
    )
    source(ADVERSARY)
    stored = json.loads(ADVERSARY.read_text(encoding="utf-8"))
    fresh = run_adversary_experiment()
    totals = fresh["totals"]
    value("Cases", f"{totals['cases']} requests over {len(fresh['dimensions'])} attack dimensions")
    value(
        "Legitimate", f"{totals['legitimate']} by the scenario predicate, independent of the code"
    )
    value("Authorized", f"{totals['authorized']}, effects applied {totals['effects_applied']}")
    value(
        "Replay",
        f"{fresh['replay']['resubmitted']} resubmitted, {fresh['replay']['effects_applied']} new effects",
    )
    for row in fresh["single_violation_codes"][:3]:
        value("", f"{row['dimension']}={row['variant']}  refused {row['code']}")
    value("", f"... and {len(fresh['single_violation_codes']) - 3} more named refusals")
    for name, row in fresh["ablations"].items():
        value("", f"{name} readmits {', '.join(row['admitted_attack_variants'])}")
    verdict(
        totals["disagreements"] == 0 and fresh["passed"],
        f"{totals['adversarial']} adversarial requests admitted nothing, and every removed "
        "check readmitted exactly what it was holding back",
        "adversary sweep",
    )
    verdict(
        fresh == stored,
        "the live sweep reproduces the stored artifact exactly",
        "adversary sweep",
    )
    note(
        "The refusal histogram is order-dependent, so the count is a saturation number and not "
        "7,556 distinct mechanisms. The named-reason claim is the single-violation table."
    )


def step_9_cost() -> None:
    heading(9, "What enforcement costs")
    claim("The complete enforcement path is sub-millisecond and about 2.7 KB per request.")
    source(OFFLINE_CORE)
    core = json.loads(OFFLINE_CORE.read_text(encoding="utf-8"))
    benchmark = core["benchmark"]
    timing = benchmark["verification_and_atomic_effect_ms"]
    value(
        "Latency",
        f"median {timing['median']} ms, p95 {timing['p95']}, p99 {timing['p99']}, max {timing['max']}",
    )
    value(
        "Payload",
        f"{benchmark['prototype_encoded_bytes']['total']} bytes including the policy snapshot",
    )
    value("Iterations", f"{benchmark['iterations']} authorizations, {benchmark['effects']} effects")
    value("Machine", str(benchmark["environment"]["platform"]))
    note(
        "These are stored measurements, not a live re-run: one machine, one run, no interval. "
        "Excluded: network transport, remote tools, model inference, registry signature verification."
    )


def step_10_open() -> None:
    heading(10, "What is not a result")
    claim("The boundary is part of the result, so it is shown rather than asked about.")
    open_gate(
        "The predeclared live-model protocol is unrun; it needs credential and spend authority."
    )
    open_gate(
        "No remote effect adapter has been run under timeout, retry, restart or reconciliation faults."
    )
    open_gate(
        "The independent-reviewer gate is not closed; the proof review was not done by an outside party."
    )
    open_gate(
        "Neither replay model has a busy or abort state, so STORE_UNAVAILABLE is tested, not modelled."
    )
    open_gate("Tier-1 model evidence does not prove which weights executed.")
    open_gate("A grant bounds action, resource and amount, not the principal's intent to pay once.")


STEPS: tuple[tuple[int, Callable[[], None]], ...] = (
    (1, step_1_provenance),
    (2, step_2_arms),
    (3, step_3_contrast),
    (4, step_4_conformance),
    (5, step_5_comparative),
    (6, step_6_replay),
    (7, step_7_mutation_gate),
    (8, step_8_adversary),
    (9, step_9_cost),
    (10, step_10_open),
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pause", action="store_true", help="wait for Enter between steps")
    parser.add_argument("--only", type=int, nargs="+", metavar="N", help="run only these steps")
    arguments = parser.parse_args()

    selected = [s for s in STEPS if not arguments.only or s[0] in arguments.only]
    for index, (number, run) in enumerate(selected):
        run()
        if arguments.pause and index < len(selected) - 1:
            try:
                input(f"\n{DIM}  [Enter] for step {selected[index + 1][0]}{RESET}")
            except EOFError:
                break

    print(f"\n{BOLD}{'=' * 78}{RESET}")
    if failures:
        print(
            f"{RED}{len(failures)} step(s) disagreed with their stored artifact: {', '.join(failures)}{RESET}"
        )
        return 1
    print(f"{GREEN}Every recomputed value agrees with its stored artifact.{RESET}")
    print(
        f"{DIM}RECOMPUTED lines were derived just now from raw inputs; READ lines report what a "
        f"stored artifact says about itself.{RESET}"
    )
    print(f"{DIM}Full gate: PACT_TLA2TOOLS_JAR=... python scripts/verify.py{RESET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
