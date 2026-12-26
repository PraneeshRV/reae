"""Conformance profile version 3 (docs/pact/PROFILE_V3.md)."""

import json

import pytest

from src.pact import pep
from src.pact.provenance import ArgumentRequirement
from src.pact_lab.conformance import (
    PROFILE_V2,
    PROFILE_V3,
    ROOT,
    build_dispatch_report,
    build_reference_report,
    load_json,
    validate_report,
)

REPLAY = ROOT / "results/paper/replay-crash-model-v1.json"
S1 = "S1-single-effect-per-record"


def _failing(report):
    verdict = validate_report(report, load_json(PROFILE_V3))
    return {c for c, passed in verdict["case_gates"].items() if not passed}, verdict["levels"]


def test_version_3_only_adds_to_version_2():
    old, new = load_json(PROFILE_V2), load_json(PROFILE_V3)
    assert {c: new["cases"][c] for c in old["cases"]} == old["cases"]
    assert {r: new["relations"][r] for r in old["relations"]} == old["relations"]
    assert (len(new["cases"]), len(new["relations"])) == (17, 6)


@pytest.mark.parametrize("build", [build_reference_report, build_dispatch_report])
def test_both_compositions_pass_every_case_with_the_single_effect_rule(build):
    failing, levels = _failing(build(REPLAY, profile_version=3, single_effect=True))
    assert not failing and all(levels.values())


@pytest.mark.parametrize("build", [build_reference_report, build_dispatch_report])
def test_without_the_rule_only_the_optional_level_fails(build):
    failing, levels = _failing(build(REPLAY, profile_version=3))
    assert failing == {"effect-new-identifier"}
    assert [name for name, passed in levels.items() if not passed] == [S1]


def test_version_3_catches_the_payee_defect_that_version_2_missed(monkeypatch):
    """The policy as it was before 2026-12-26: evidence about whichever vendor the request names."""

    corrected = pep.PaymentProvenancePolicy.requirements_for

    def defective(self, request):
        resource = (
            f"invoice:{request.invoice_id}" if request.vendor == "ACME" else "invoice:INV-2049"
        )
        return {
            **corrected(self, request),
            "vendor": ArgumentRequirement("vendor.registry", resource),
        }

    monkeypatch.setattr(pep.PaymentProvenancePolicy, "requirements_for", defective)
    failing, levels = _failing(
        build_reference_report(REPLAY, profile_version=3, single_effect=True)
    )
    assert failing == {"origin-other-payee"} and not levels["O1-receiver-origin"]
    v2 = validate_report(build_reference_report(REPLAY, profile_version=2), load_json(PROFILE_V2))
    assert v2["passed"]


@pytest.mark.parametrize(
    "name,missing",
    [
        ("biscuit-shared", ["effect-new-identifier", "origin-other-signer", "origin-value-substituted"]),
        ("biscuit-per-argument", []),
    ],
)  # fmt: skip
def test_stored_biscuit_reports_give_the_stored_verdict(name, missing):
    stored = json.loads((ROOT / f"results/guide/profile-v3/{name}.json").read_text())
    assert validate_report(stored["report"], load_json(PROFILE_V3)) == stored["verdict"]
    assert stored["failing_cases"] == missing
