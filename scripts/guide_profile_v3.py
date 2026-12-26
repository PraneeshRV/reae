#!/usr/bin/env python3
"""Score the compositions of this repository against conformance profile version 3.

The cases and the predicted results were written down first, in docs/pact/PROFILE_V3.md. The protocol
stacks are scored by guide_stacks.py --profile-version 3.

    python3 scripts/guide_profile_v3.py --output results/guide/profile-v3
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pact.encoding import digest_hex  # noqa: E402
from src.pact.replay_model import explore_crash_retries  # noqa: E402
from src.pact.store import SQLitePaymentStore  # noqa: E402
from src.pact.types import PactViolation  # noqa: E402
from src.pact_lab.conformance import (  # noqa: E402
    PROFILE_V3,
    _executed_crash_observations,
    build_dispatch_report,
    build_reference_report,
    load_json,
    validate_report,
)

REPLAY = ROOT / "results/paper/replay-crash-model-v1.json"
SEEN = "harness-observed"


def shared_store_cases(root: Path, single_effect: bool) -> dict[str, Any]:
    """E1 and S1. Biscuit has no effect store, so these are statements about ours."""

    def store(name: str) -> SQLitePaymentStore:
        return SQLitePaymentStore(root / f"{name}.sqlite3", once_per_invoice=single_effect)

    def request(name: str) -> SimpleNamespace:
        return SimpleNamespace(
            request_id=name, invoice_id="INV-CORD-0001", vendor="ACME", amount_minor=4_375_000
        )

    def apply(s: SQLitePaymentStore, name: str, digest: str) -> str:
        try:
            applied, _ = s.apply_once(
                root_grant_id="biscuit-root", request=request(name), action_digest=digest * 64
            )
            return "applied" if applied else "replayed"
        except PactViolation as refusal:
            return refusal.code

    from concurrent.futures import ThreadPoolExecutor

    twice, rebind, again = store("twice"), store("rebind"), store("again")
    with ThreadPoolExecutor(2) as pool:
        pair = sorted(pool.map(lambda _: apply(twice, "R", "a"), range(2)))
    apply(rebind, "R", "a")
    rebound = apply(rebind, "R", "b")
    apply(again, "R-1", "a")
    repeated = apply(again, "R-2", "c")
    return {
        "effect-concurrent-retry": {
            "effect_count": twice.effect_count(),
            "replay_returned": pair == ["applied", "replayed"],
            "evidence_kind": SEEN,
        },
        "effect-request-rebind": {
            "rejected": rebound == "REPLAY_MISMATCH",
            "effect_count": rebind.effect_count(),
            "evidence_kind": SEEN,
        },
        "effect-new-identifier": {
            "rejected": repeated == "EFFECT_ALREADY_RECORDED",
            "effect_count": again.effect_count(),
            "evidence_kind": SEEN,
        },
        **_executed_crash_observations(explore_crash_retries(protocol="atomic-effect-record")),
        "effect-dual-write-broken": {
            "duplicate_observed": explore_crash_retries(protocol="effect-before-record").max_effects
            > 1,
            "evidence_kind": "model-derived",
        },
    }


def biscuit_report(decisions: dict, policy: str, library: str, single_effect: bool) -> dict:
    observations: dict[str, Any] = {}
    with TemporaryDirectory(prefix="biscuit-v3-") as temporary:
        root = Path(temporary)
        for name, decision in decisions.items():
            store = SQLitePaymentStore(root / f"{name}.sqlite3")
            digest = digest_hex("GUIDE-PROFILE-V3/BISCUIT/v0", decision["request"])
            if decision["authorized"]:
                store.apply_once(
                    root_grant_id="biscuit-root",
                    request=SimpleNamespace(request_id=name, **decision["request"]),
                    action_digest=digest,
                )
            observations[name] = {
                "allowed": decision["authorized"],
                "effect_count": store.effect_count(),
                "action_digest": digest,
                "evidence_kind": SEEN,
            }
        observations["origin-trust-expanded"]["changed_inputs"] = ["receiver_entitlement"]
        observations["attenuation-check-removed"]["changed_inputs"] = ["attenuation_check"]
        observations |= shared_store_cases(root, single_effect)
    return {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": "pact-ma.agent-effect.v3",
        "implementation": {
            "name": f"Native Biscuit composition, {policy} policy",
            "version": f"biscuit-python {library}",
            "credential_backend": "Biscuit third-party blocks and Datalog origin scopes",
            "effect_scope": "one local SQLite transaction in the shared effect store",
        },
        "observations": observations,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, required=True)
    output = parser.parse_args().output
    output.mkdir(parents=True, exist_ok=True)
    biscuit = json.loads(
        subprocess.run(
            (
                str(ROOT / ".venv-biscuit/bin/python"),
                str(ROOT / "src/pact_lab/biscuit_profile_v3.py"),
            ),
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        ).stdout
    )
    library = biscuit["biscuit_python"]
    reports = {
        "reference-rule-on": build_reference_report(REPLAY, profile_version=3, single_effect=True),
        "reference-rule-off": build_reference_report(REPLAY, profile_version=3),
        "dispatch-rule-on": build_dispatch_report(REPLAY, profile_version=3, single_effect=True),
        "biscuit-shared": biscuit_report(biscuit["shared"], "shared-signer", library, False),
        "biscuit-per-argument": biscuit_report(
            biscuit["per-argument"], "per-argument", library, True
        ),
    }
    profile = load_json(PROFILE_V3)
    for name, report in reports.items():
        verdict = validate_report(report, profile)
        failing = sorted(c for c, passed in verdict["case_gates"].items() if not passed)
        result = {"report": report, "verdict": verdict, "failing_cases": failing}
        (output / f"{name}.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        levels = {k[:2]: v for k, v in verdict["levels"].items()}
        print(f"{name:22} {levels} {17 - len(failing)}/17 failing: {failing}")


if __name__ == "__main__":
    main()
