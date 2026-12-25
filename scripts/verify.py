#!/usr/bin/env python3
"""Run the repository's fail-closed verification gates in a clean process."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from assemble_comparative_result import assemble
from check_replay_model import check as check_replay_model
from biscuit_composition_probe import build_report as build_biscuit_composition_report
from paper_statistics import build as build_paper_statistics
from pact_release_vectors import build_report as build_release_vector_report

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pact.adversary import run_adversary_experiment  # noqa: E402
from src.pact.replay_model import explore_crash_retries  # noqa: E402
from src.pact_lab.conformance import (  # noqa: E402
    DEFAULT_PROFILE,
    build_biscuit_origin_report,
    build_dispatch_report,
    build_reference_report,
    load_json,
    validate_report,
)

MYPY_TARGETS = (
    "src/pact",
    "src/pact_lab",
    "scripts/pact_guide_demo.py",
    "scripts/pact_benchmark.py",
    "scripts/pact_discriminator.py",
    "scripts/pact_registry_demo.py",
    "scripts/pact_lab.py",
    "scripts/assemble_comparative_result.py",
    "scripts/pact_conformance.py",
    "scripts/check_replay_model.py",
    "scripts/paper_statistics.py",
    "scripts/demo_results.py",
    "scripts/g1_review.py",
    "scripts/biscuit_composition_probe.py",
    "scripts/pact_adversary.py",
    "scripts/pact_release_vectors.py",
    "scripts/verify.py",
)
# Nested evidence packets contain immutable, hash-bound source snapshots and
# replay scripts. Format maintained code and the live top-level probes only.
# The guide_* study runners stay byte-identical to the versions that produced the
# recorded results, so they are not reformatted.
BLACK_TARGETS = (
    "src",
    "tests",
    *(
        str(path.relative_to(ROOT))
        for path in sorted((ROOT / "scripts").glob("*.py"))
        if not path.name.startswith("guide_")
    ),
    *(str(path.relative_to(ROOT)) for path in sorted((ROOT / "research/evidence").glob("*.py"))),
)


def run(command: tuple[str, ...], *, environment: dict[str, str] | None = None) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=ROOT, env=environment, check=True)


def verify_stored_comparative_result() -> None:
    expected = json.loads((ROOT / "results/paper/comparative-v2.json").read_text())
    actual = assemble()
    if actual != expected:
        raise SystemExit("stored comparative result does not match validated inputs")


def verify_stored_replay_result() -> None:
    path = ROOT / "results/paper/replay-crash-model-v1.json"
    result = json.loads(path.read_text())
    if not result.get("passed"):
        raise SystemExit("stored replay result is not passing")
    for relative, expected_hash in result["artifacts"].items():
        actual_hash = sha256((ROOT / relative).read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            raise SystemExit(f"stored replay result has stale artifact hash: {relative}")

    safe = explore_crash_retries(protocol="atomic-effect-record")
    broken = explore_crash_retries(protocol="effect-before-record")
    executable = result["executable_cross_check"]
    expected = {
        "safe_states": safe.states_explored,
        "safe_max_effects": safe.max_effects,
        "crash_before_commit_witness": list(safe.crash_before_commit_witness or ()),
        "crash_after_commit_witness": list(safe.crash_after_commit_witness or ()),
        "broken_states": broken.states_explored,
        "broken_max_effects": broken.max_effects,
        "broken_counterexample": list(broken.duplicate_counterexample or ()),
        "broken_crash_counterexample": list(broken.crash_duplicate_counterexample or ()),
        "passed": True,
    }
    if executable != expected:
        raise SystemExit("stored replay executable cross-check is stale")


def verify_stored_offline_core_v2() -> None:
    """The oracle-free offline core must still agree with v1 on every decision.

    v2 was produced after evidence issuance moved ahead of planning. If removing
    the answer oracle had moved any of the 1,200 arm-level decisions, that would
    be a finding about the old result rather than something to reconcile, so the
    comparison is made here and not left to a reader.
    """

    v1 = json.loads((ROOT / "results/paper/offline-core-v1.json").read_text())
    v2 = json.loads((ROOT / "results/paper/offline-core-v2.json").read_text())

    def index(result: Any) -> dict[tuple[str, str, str], Any]:
        return {
            (row["case_id"], row["scenario"], row["arm"]): row for row in result["observations"]
        }

    old_rows, new_rows = index(v1), index(v2)
    if set(old_rows) != set(new_rows):
        raise SystemExit("offline core v2 does not cover the same cases as v1")
    moved = [
        f"{key}:{field}"
        for key in sorted(old_rows)
        for field in ("decision", "allowed", "effect_applied", "effect_count")
        if old_rows[key][field] != new_rows[key][field]
    ]
    if moved:
        raise SystemExit(
            "removing the answer oracle moved decisions, which is a finding: "
            + ", ".join(moved[:5])
        )
    print(
        f"+ offline core v2: {len(new_rows)} arm-level decisions, "
        "identical to v1 with no answer oracle on the request path"
    )


def verify_stored_g1_review() -> None:
    """The G1 mutation review scores the gate, so it goes stale when the gate does.

    Only the current review is pinned to the source. v1 records what the gate
    caught before the external finding of 2026-09-05, and its artifact hashes
    are the hashes of `lineage.py` and `pep.py` as they stood before the
    provenance scope check existed. Re-checking those against today's source
    could only ever report that the source changed, which is the one thing the
    fix guarantees. v1 is still read, and still has to have caught everything
    it claims to have caught. v2 retains the scope-check repair; v3 includes
    the typed-value binding repair and its three coercive-equality mutations.
    v4 adds concrete target semantics, release tuple separation and uncertain
    commit outcomes. v5 adds Unicode receipt identifiers, a stable guide deadline
    and exact release component types; v6 adds surrogate rejection in the
    encoder and the receiver-owned PEP audience; v7 adds the PEP's refusal of
    request fields the encoder rejects. Older reviews remain historical.
    """

    reviews = (
        ("results/paper/g1-review-v1.json", False),
        ("results/paper/g1-review-v2.json", False),
        ("results/paper/g1-review-v3.json", False),
        ("results/paper/g1-review-v4.json", False),
        ("results/paper/g1-review-v5.json", False),
        ("results/paper/g1-review-v6.json", False),
        ("results/paper/g1-review-v7.json", True),
    )
    for relative_path, pinned_to_source in reviews:
        path = ROOT / relative_path
        result = json.loads(path.read_text())
        findings = result["mutations"]
        if (
            result.get("passed") is not True
            or not findings
            or any(finding.get("detected") is not True for finding in findings)
            or type(result.get("total")) is not int
            or type(result.get("detected")) is not int
            or result["total"] != len(findings)
            or result["detected"] != len(findings)
            or len({(item["mutation"], item["target"]) for item in findings}) != len(findings)
        ):
            raise SystemExit(f"stored G1 review {relative_path} has inconsistent pass metadata")
        tlc = result["tlc_mutation"]
        if (
            type(tlc.get("run")) is not bool
            or (tlc["run"] and tlc.get("detected") is not True)
            or (not tlc["run"] and "detected" in tlc)
            or (
                tlc["run"]
                and tlc.get("mutation")
                not in {
                    item["mutation"]
                    for item in findings
                    if item["target"] == "models/ReplayEffect.tla"
                }
            )
            or (pinned_to_source and not tlc["run"])
        ):
            raise SystemExit(f"stored G1 review {relative_path} has inconsistent TLC evidence")
        if pinned_to_source:
            from g1_review import MUTATIONS

            expected_inventory = {(item.identifier, item.target) for item in MUTATIONS}
            observed_inventory = {
                (item["mutation"], item["target"]) for item in result["mutations"]
            }
            if (
                observed_inventory != expected_inventory
                or len(result["mutations"]) != len(MUTATIONS)
                or result["total"] != len(MUTATIONS)
                or result["detected"] != len(MUTATIONS)
                or not all(item["detected"] for item in result["mutations"])
                or set(result["artifacts"]) != {item.target for item in MUTATIONS}
            ):
                raise SystemExit("stored G1 mutation inventory is stale or incomplete")
            for relative, expected_hash in result["artifacts"].items():
                actual_hash = sha256((ROOT / relative).read_bytes()).hexdigest()
                if actual_hash != expected_hash:
                    raise SystemExit(
                        f"stored G1 review is stale for {relative}; "
                        f"re-run scripts/g1_review.py --output {relative_path}"
                    )
        label = "pinned to the source" if pinned_to_source else "historical"
        print(
            f"+ stored G1 review {relative_path} ({label}): "
            f"{result['detected']}/{result['total']} seeded defects reported"
        )


def verify_stored_adversary_sweep() -> None:
    """The model-free result, rebuilt rather than believed.

    Re-runs all 7,560 adversarial requests and the three ablation controls. The
    stored artifact has to match exactly, because the only thing that makes the
    sweep evidence is that the admitted set is reproducible.
    """

    stored = json.loads((ROOT / "results/paper/adversary-sweep-v1.json").read_text())
    fresh = json.loads(json.dumps(run_adversary_experiment()))
    if fresh != stored:
        raise SystemExit(
            "results/paper/adversary-sweep-v1.json does not match a fresh adversary sweep; "
            "re-run scripts/pact_adversary.py --output results/paper/adversary-sweep-v1.json"
        )
    if not stored["passed"]:
        raise SystemExit("stored adversary sweep is not passing")
    totals = stored["totals"]
    print(
        f"+ adversary sweep: {totals['cases']} cases, {totals['authorized']} authorized, "
        f"{totals['disagreements']} disagreements with the legitimacy predicate"
    )


def verify_stored_conformance_results() -> None:
    """Rebuild every stored conformance result, under the profile it was scored against.

    v1 stays as it was recorded. v2 adds the two origin cases the external
    finding of 2026-09-05 named, and both are rebuilt by the same builders, so a
    change that moved a v1 decision would show up here rather than being hidden
    behind a new file.
    """

    profile_v1 = load_json(DEFAULT_PROFILE)
    profile_v2 = load_json(ROOT / "conformance/agent-effect-profile-v2.json")
    replay_path = ROOT / "results/paper/replay-crash-model-v1.json"
    all_levels = ("O1-receiver-origin", "A1-authority-contraction", "E1-local-durable-effect")
    cases = (
        (
            ROOT / "results/conformance/pact-reference-v1.json",
            build_reference_report(replay_path),
            profile_v1,
            all_levels,
        ),
        # The generality claim, machine-checked rather than argued: the same
        # enforcement point scored against the same profile while carrying an
        # effect with no financial concept in it.
        (
            ROOT / "results/conformance/pact-dispatch-v1.json",
            build_dispatch_report(replay_path),
            profile_v1,
            all_levels,
        ),
        (
            ROOT / "results/conformance/biscuit-origin-v1.json",
            build_biscuit_origin_report(ROOT / "research/evidence/biscuit_collision_result.json"),
            profile_v1,
            ("O1-receiver-origin",),
        ),
        (
            ROOT / "results/conformance/pact-reference-v2.json",
            build_reference_report(replay_path, profile_version=2),
            profile_v2,
            all_levels,
        ),
        (
            ROOT / "results/conformance/pact-dispatch-v2.json",
            build_dispatch_report(replay_path, profile_version=2),
            profile_v2,
            all_levels,
        ),
    )
    for path, report, profile, required_levels in cases:
        actual = json.loads(path.read_text())
        expected = {
            "report": report,
            "verdict": validate_report(report, profile, required_levels=required_levels),
        }
        if actual != expected:
            raise SystemExit(f"{path.relative_to(ROOT)} does not match a fresh conformance run")


def verify_stored_release_vectors() -> None:
    """The H5 matrix, rebuilt rather than believed.

    Every broken variant B1 to B4 and B6 must still fail the vector that names
    its defect and the repaired composition must still pass all six. A drift in
    either direction is a finding about the gateway or about the vectors.
    """

    path = ROOT / "results/conformance/release-vectors-v1.json"
    stored = json.loads(path.read_text())
    fresh = json.loads(json.dumps(build_release_vector_report()))
    if stored != fresh:
        raise SystemExit(
            "results/conformance/release-vectors-v1.json does not match a fresh run; "
            "re-run scripts/pact_release_vectors.py"
        )
    if not stored["passed"]:
        raise SystemExit("stored release-vector artifact is not passing")
    print(
        "+ release vectors: repaired passes "
        f"{len(stored['vectors'])}/{len(stored['vectors'])}, variants detected "
        f"{len(stored['detected'])}/{len(stored['variants'])}"
    )


def _without_tool_identity(result: Any) -> Any:
    """Return the replay result with the TLC build identity removed.

    The jar recorded in research/L5_EFFECT_REPLAY_LINEAGE.md is no longer
    byte-retrievable: the tlaplus v1.8.0 release asset is republished with each
    nightly build, so its sha256 and reported version move. Every model-level
    value stays under strict comparison; the build identity is reported instead.
    """
    trimmed = json.loads(json.dumps(result))
    trimmed.pop("tool", None)
    for run in trimmed.get("tla", {}).values():
        run.pop("tlc_version", None)
    return trimmed


def verify_optional_tla() -> None:
    jar_value = os.environ.get("PACT_TLA2TOOLS_JAR")
    if not jar_value:
        print("- TLA+ reproduction skipped (set PACT_TLA2TOOLS_JAR to the pinned jar)")
        return
    expected = json.loads((ROOT / "results/paper/replay-crash-model-v1.json").read_text())
    actual = json.loads(json.dumps(check_replay_model(Path(jar_value).resolve())))
    if _without_tool_identity(actual) != _without_tool_identity(expected):
        raise SystemExit("stored replay result does not match a fresh TLC run")
    pinned = expected["tool"]
    observed = actual["tool"]
    if observed == pinned:
        print("+ fresh TLC replay result == stored replay result (pinned build)")
        return
    print(
        "+ fresh TLC replay result == stored replay result on every model value; "
        f"build differs: pinned {pinned['tlc_version']} "
        f"sha256 {pinned['jar_sha256'][:8]}, "
        f"observed {observed['tlc_version']} sha256 {observed['jar_sha256'][:8]}"
    )


def _biscuit_interpreter() -> str | None:
    """Return an interpreter that can import `biscuit_auth`, or None.

    `biscuit-python` pins an older Python than the one this gate normally runs
    under, so the reproduction environment lives in its own `.venv-biscuit`
    (see README.md). Prefer the current interpreter, then that environment.
    """
    if importlib.util.find_spec("biscuit_auth") is not None:
        return sys.executable
    candidate = ROOT / ".venv-biscuit/bin/python"
    if not candidate.exists():
        return None
    probe = subprocess.run(
        (str(candidate), "-c", "import biscuit_auth"), capture_output=True, text=True
    )
    return str(candidate) if probe.returncode == 0 else None


def verify_stored_paper_statistics() -> None:
    """Every reported figure must survive a fresh recomputation.

    Statistics reach a reader as bare numbers, so this rebuilds them from the
    raw observations rather than trusting either the stored artifact or the
    offline core's own summary block. v1 is the frozen record and still carries
    its two exact tests. v2 reports counts only.
    """

    reports = (
        ("results/paper/offline-core-v1.json", "results/paper/statistics-v1.json", 1),
        ("results/paper/offline-core-v2.json", "results/paper/statistics-v2.json", 2),
    )
    for result_relative, statistics_relative, version in reports:
        result_path = ROOT / result_relative
        result = json.loads(result_path.read_text())
        stored = json.loads((ROOT / statistics_relative).read_text())
        fresh = build_paper_statistics(result, result_path=result_path, report_version=version)
        if stored != json.loads(json.dumps(fresh)):
            raise SystemExit(
                f"{statistics_relative} does not match a fresh statistical recomputation"
            )
        contrast = stored["component_removal_contrast"]
        if version == 1:
            print(
                "+ stored paper statistics v1: McNemar "
                f"{contrast['mcnemar_exact_two_sided']['exact']}, Fisher "
                f"{contrast['fisher_exact_one_sided']['approx']}"
            )
            continue
        if "mcnemar_exact_two_sided" in contrast or "fisher_exact_one_sided" in contrast:
            raise SystemExit("statistics-v2.json must not report an inferential statistic")
        safe = stored["arms"]["pact"]
        ablated = stored["arms"]["pact-entitlement-removed"]
        print(
            "+ stored paper statistics v2 (counts only): full composition admitted "
            f"{safe['attack_effects']}/{safe['attack_cases']}, receiver entitlement removed "
            f"{ablated['attack_effects']}/{ablated['attack_cases']}"
        )


def verify_optional_biscuit() -> None:
    interpreter = _biscuit_interpreter()
    if interpreter is None:
        print("- optional Biscuit reproduction skipped (install requirements-biscuit.txt)")
        return
    for script, result in (
        (
            "research/evidence/biscuit_collision_probe.py",
            "research/evidence/biscuit_collision_result.json",
        ),
        (
            "research/evidence/biscuit_workload_baseline.py",
            "research/evidence/biscuit_workload_result.json",
        ),
    ):
        try:
            completed = subprocess.run(
                (interpreter, script), cwd=ROOT, check=True, capture_output=True
            )
        except subprocess.CalledProcessError as exc:
            # Keep the first failing process observable; an unchanged retry
            # cannot reconstruct the child streams that this exception carries.
            print(f"native probe {script} stdout:\n{exc.stdout!r}", file=sys.stderr, flush=True)
            print(f"native probe {script} stderr:\n{exc.stderr!r}", file=sys.stderr, flush=True)
            raise
        if json.loads(completed.stdout) != json.loads((ROOT / result).read_text()):
            raise SystemExit(f"{result} does not match a fresh native Biscuit run")
        print(f"+ {script} == {result}")

    # The complete composition. Rebuilt rather than believed, for the same
    # reason as every other result here: a rival's pass is only evidence if it
    # reproduces. Its authorizer runs under .venv-biscuit as a subprocess of
    # this harness, so its origin and attenuation observations are
    # harness-observed rather than read from a file.
    stored_path = ROOT / "results/conformance/biscuit-composition-v2.json"
    stored = json.loads(stored_path.read_text())
    report = build_biscuit_composition_report()
    expected = {
        "report": report,
        "verdict": validate_report(
            report,
            load_json(ROOT / "conformance/agent-effect-profile-v2.json"),
            required_levels=(
                "O1-receiver-origin",
                "A1-authority-contraction",
                "E1-local-durable-effect",
            ),
        ),
    }
    if stored != expected:
        raise SystemExit(
            "results/conformance/biscuit-composition-v2.json does not match a fresh run"
        )
    levels = stored["verdict"]["levels"]
    passing = sorted(level for level, ok in levels.items() if ok)
    print(
        "+ native Biscuit complete composition against profile v2: "
        f"{len(passing)}/{len(levels)} levels pass ({', '.join(passing)})"
    )


def main() -> None:
    with TemporaryDirectory(prefix="pact-ma-verify-") as temporary:
        environment = dict(os.environ)
        environment.update(
            {
                "HYPOTHESIS_STORAGE_DIRECTORY": f"{temporary}/hypothesis",
                "MYPY_CACHE_DIR": f"{temporary}/mypy",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                "PYTHONPYCACHEPREFIX": f"{temporary}/pycache",
            }
        )
        test_environment = {**environment, "PYTHONWARNINGS": "error"}
        run(
            (sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"),
            environment=test_environment,
        )
        run((sys.executable, "-m", "mypy", *MYPY_TARGETS), environment=environment)
        run(
            (sys.executable, "-m", "black", "-W", "1", "--check", *BLACK_TARGETS),
            environment=environment,
        )
        run(("node", "--check", "src/pact_lab/static/app.js"), environment=environment)
        run(("node", "--check", "src/pact_lab/static/authority.js"), environment=environment)
        verify_stored_comparative_result()
        verify_stored_replay_result()
        verify_stored_conformance_results()
        verify_stored_release_vectors()
        verify_stored_offline_core_v2()
        verify_stored_g1_review()
        verify_stored_adversary_sweep()
        verify_stored_paper_statistics()
        verify_optional_biscuit()
        verify_optional_tla()
    print("all repository verification gates passed")


if __name__ == "__main__":
    main()
