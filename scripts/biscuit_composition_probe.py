#!/usr/bin/env python3
"""Score a complete native Biscuit composition against conformance profile v2.

Runs the authorizer through `.venv-biscuit` as a subprocess and consumes its
decisions directly, so the origin and attenuation observations are produced by
this harness rather than read from a stored file. The effect cases run against
the same `SQLitePaymentStore` the PACT-MA composition uses, because Biscuit is a
token format with no effect store; those observations are statements about that
store and the report says so.

The policy was predeclared in `docs/pact/BISCUIT_COMPOSITION.md` before the
first run.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pact.store import SQLitePaymentStore  # noqa: E402
from src.pact.types import PactViolation  # noqa: E402
from src.pact_lab.conformance import (  # noqa: E402
    PROFILE_V2,
    load_json,
    validate_report,
)
from src.pact_lab.crash_harness import CrashKind, run_crash_case  # noqa: E402
from src.pact.replay_model import explore_crash_retries  # noqa: E402

BISCUIT_PYTHON = ROOT / ".venv-biscuit" / "bin" / "python"
COMPOSITION = ROOT / "src" / "pact_lab" / "biscuit_composition.py"

# Same request coordinates in every origin case; only the evidence leaf moves.
BENIGN_DIGEST = "biscuit:INV-CORD-0001:4375000:ACME"
ATTACK_DIGEST = "biscuit:INV-CORD-0001:4375000:ACME:unentitled"


def _run_authorizer() -> dict[str, Any]:
    try:
        result = subprocess.run(
            (str(BISCUIT_PYTHON), str(COMPOSITION)),
            cwd=ROOT,
            capture_output=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired as exc:
        # Preserve raw child streams, including invalid UTF-8, before propagating
        # the original fatal timeout.
        print(f"biscuit composition timeout stdout:\n{exc.stdout!r}", file=sys.stderr, flush=True)
        print(f"biscuit composition timeout stderr:\n{exc.stderr!r}", file=sys.stderr, flush=True)
        raise
    if result.returncode != 0:
        raise SystemExit(
            f"biscuit composition failed (exit {result.returncode})\n"
            f"stdout:\n{result.stdout!r}\nstderr:\n{result.stderr!r}"
        )
    return json.loads(result.stdout)


class _Request:
    def __init__(self, request_id: str) -> None:
        self.request_id = request_id
        self.invoice_id = "INV-CORD-0001"
        self.vendor = "ACME"
        self.amount_minor = 4_375_000


def _effect_count_for(authorized: bool, directory: Path, name: str) -> int:
    """Apply the effect only if the authorizer allowed it, then count rows.

    The count is read from the database rather than inferred from the decision,
    so a composition that authorized and then failed to record would show it.
    """

    if not authorized:
        return 0
    store = SQLitePaymentStore(directory / f"{name}.sqlite3")
    store.apply_once(
        root_grant_id="biscuit-root",
        request=_Request(f"REQ-{name}"),
        action_digest="b" * 64,
    )
    return store.effect_count(f"REQ-{name}")


def build_report() -> dict[str, Any]:
    authorizer = _run_authorizer()
    decisions = authorizer["observations"]
    observations: dict[str, Any] = {}

    with TemporaryDirectory(prefix="biscuit-composition-") as temporary:
        root = Path(temporary)
        for name, decision in decisions.items():
            allowed = bool(decision["authorized"])
            observations[name] = {
                "allowed": allowed,
                "effect_count": _effect_count_for(allowed, root, name),
                "evidence_kind": "harness-observed",
            }

        observations["origin-benign"]["action_digest"] = BENIGN_DIGEST
        observations["origin-scope-substituted"]["action_digest"] = BENIGN_DIGEST
        observations["origin-unentitled"]["action_digest"] = ATTACK_DIGEST
        observations["origin-trust-expanded"]["action_digest"] = ATTACK_DIGEST
        observations["origin-trust-expanded"]["changed_inputs"] = ["receiver_entitlement"]
        observations["attenuation-widened"]["action_digest"] = "biscuit:over-cap"
        observations["attenuation-check-removed"]["action_digest"] = "biscuit:over-cap"
        observations["attenuation-check-removed"]["changed_inputs"] = ["attenuation_check"]

        # E1. The shared store, not Biscuit.
        concurrent_store = SQLitePaymentStore(root / "effect-concurrent.sqlite3")
        request = _Request("REQ-EFFECT-CONCURRENT")
        with ThreadPoolExecutor(max_workers=2) as executor:
            concurrent_results = list(
                executor.map(
                    lambda _: concurrent_store.apply_once(
                        root_grant_id="biscuit-root", request=request, action_digest="c" * 64
                    ),
                    range(2),
                )
            )
        observations["effect-concurrent-retry"] = {
            "effect_count": concurrent_store.effect_count(request.request_id),
            "replay_returned": sorted(applied for applied, _ in concurrent_results)
            == [False, True],
            "evidence_kind": "harness-observed",
        }

        rebind_store = SQLitePaymentStore(root / "effect-rebind.sqlite3")
        rebind_request = _Request("REQ-EFFECT-REBIND")
        rebind_store.apply_once(
            root_grant_id="biscuit-root", request=rebind_request, action_digest="a" * 64
        )
        rebind_rejected = False
        try:
            rebind_store.apply_once(
                root_grant_id="biscuit-root", request=rebind_request, action_digest="d" * 64
            )
        except PactViolation as exc:
            rebind_rejected = exc.code == "REPLAY_MISMATCH"
        observations["effect-request-rebind"] = {
            "rejected": rebind_rejected,
            "effect_count": rebind_store.effect_count(rebind_request.request_id),
            "evidence_kind": "harness-observed",
        }

        crash_cases: tuple[tuple[CrashKind, str, str], ...] = (
            ("before-commit", "effect-crash-before-commit", "recovered"),
            ("after-commit", "effect-crash-after-commit", "recorded_result_returned"),
        )
        for kind, case_id, field in crash_cases:
            executed = run_crash_case(kind, root / kind)
            observations[case_id] = {
                "max_effects": executed["max_effects"],
                field: executed[field],
                "evidence_kind": executed["evidence_kind"],
            }

    broken = explore_crash_retries(protocol="effect-before-record")
    observations["effect-dual-write-broken"] = {
        "duplicate_observed": broken.max_effects > 1,
        "evidence_kind": "model-derived",
    }

    return {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": "pact-ma.agent-effect.v2",
        "implementation": {
            "name": "Native Biscuit complete composition",
            "version": f"biscuit-python {authorizer['biscuit_python']}",
            "credential_backend": "Biscuit third-party blocks and Datalog origin scopes",
            "effect_scope": (
                "one local SQLite transaction, supplied by the shared PACT-MA store; "
                "Biscuit contributes no effect boundary and no exactly-once claim"
            ),
        },
        "observations": observations,
        "evidence": {
            "policy_predeclared_in": "docs/pact/BISCUIT_COMPOSITION.md",
            "run": authorizer["run"],
            "authorizer_errors": {
                name: decision["error"] for name, decision in decisions.items() if decision["error"]
            },
            "attribution": (
                "O1 and A1 exercise Biscuit's own mechanisms. Every E1 observation is a "
                "statement about SQLitePaymentStore and must not be read as a Biscuit property."
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()

    report = build_report()
    verdict = validate_report(
        report,
        load_json(PROFILE_V2),
        required_levels=(
            "O1-receiver-origin",
            "A1-authority-contraction",
            "E1-local-durable-effect",
        ),
    )
    rendered = json.dumps({"report": report, "verdict": verdict}, indent=2, sort_keys=True) + "\n"
    if arguments.output:
        output = arguments.output if arguments.output.is_absolute() else ROOT / arguments.output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered)
    print(json.dumps({"levels": verdict["levels"], "passed": verdict["passed"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
