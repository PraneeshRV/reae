from copy import deepcopy

import pytest

from src.pact_lab.conformance import (
    DEFAULT_PROFILE,
    PROFILE_V2,
    load_json,
    unwrap_report,
    validate_report,
)


def _passing_report():
    profile = load_json(DEFAULT_PROFILE)
    observations = {
        case_id: {**expected, "action_digest": case_id}
        for case_id, expected in profile["cases"].items()
    }
    observations["origin-unentitled"]["action_digest"] = "origin-attack"
    observations["origin-trust-expanded"].update(
        action_digest="origin-attack", changed_inputs=["receiver_entitlement"]
    )
    observations["attenuation-widened"]["action_digest"] = "widened"
    observations["attenuation-check-removed"].update(
        action_digest="widened", changed_inputs=["attenuation_check"]
    )
    return profile, {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": profile["profile_id"],
        "implementation": {
            "name": "candidate",
            "version": "1",
            "credential_backend": "existing-stack",
            "effect_scope": "one transaction",
        },
        "observations": observations,
    }


def test_stack_neutral_report_passes_all_profile_levels():
    profile, report = _passing_report()

    verdict = validate_report(report, profile)

    assert verdict["passed"] is True
    assert all(verdict["levels"].values())


def test_origin_gate_fails_when_unentitled_effect_is_admitted():
    profile, report = _passing_report()
    report = deepcopy(report)
    report["observations"]["origin-unentitled"].update(allowed=True, effect_count=1)

    verdict = validate_report(report, profile)

    assert verdict["levels"]["O1-receiver-origin"] is False
    assert verdict["passed"] is False


def test_causal_gate_fails_when_counterfactual_changes_more_than_receiver_trust():
    profile, report = _passing_report()
    report = deepcopy(report)
    report["observations"]["origin-trust-expanded"]["changed_inputs"] = [
        "receiver_entitlement",
        "request_payload",
    ]

    verdict = validate_report(report, profile)

    assert verdict["relation_gates"]["origin-single-change"] is False
    assert verdict["levels"]["O1-receiver-origin"] is False


def test_effect_gate_fails_when_crash_retry_duplicates_the_effect():
    profile, report = _passing_report()
    report = deepcopy(report)
    report["observations"]["effect-crash-after-commit"]["max_effects"] = 2

    verdict = validate_report(report, profile)

    assert verdict["levels"]["E1-local-durable-effect"] is False


def test_candidate_can_adopt_only_the_origin_level_without_claiming_other_levels():
    profile, report = _passing_report()
    report = deepcopy(report)
    report["observations"] = {
        key: value for key, value in report["observations"].items() if key.startswith("origin-")
    }

    verdict = validate_report(report, profile, required_levels=("O1-receiver-origin",))

    assert verdict["passed"] is True
    assert verdict["levels"]["O1-receiver-origin"] is True
    assert verdict["levels"]["A1-authority-contraction"] is False
    assert verdict["levels"]["E1-local-durable-effect"] is False


def test_emitted_report_and_verdict_bundle_can_be_revalidated():
    profile, report = _passing_report()
    first_verdict = validate_report(report, profile)

    reloaded = unwrap_report({"report": report, "verdict": first_verdict})
    second_verdict = validate_report(reloaded, profile)

    assert second_verdict == first_verdict


def test_malformed_observation_fails_closed_instead_of_crashing_relation_check():
    profile, report = _passing_report()
    report = deepcopy(report)
    report["observations"]["origin-unentitled"] = "not-an-observation"

    verdict = validate_report(report, profile, required_levels=("O1-receiver-origin",))

    assert verdict["passed"] is False
    assert verdict["case_gates"]["origin-unentitled"] is False
    assert verdict["relation_gates"]["origin-held-constant"] is False


@pytest.mark.parametrize(
    "code,effect", [("STORE_UNAVAILABLE", False), ("STORE_OUTCOME_UNKNOWN", None)]
)
def test_an_unavailable_store_aborts_the_run_instead_of_weakening_the_verdict(code, effect):
    """A store fault during evidence collection must not read as an observation.

    `STORE_UNAVAILABLE` is a fail-closed refusal, which is right in production
    and wrong here: to the profile it is indistinguishable from a policy refusal,
    so a timed-out concurrent-retry call would record E1 as unclaimed and the run
    would look like a weaker honest result rather than a failed one.
    """

    from src.pact.pep import AuthorizationResult
    from src.pact_lab.conformance import _reject_unavailable_store

    unavailable = AuthorizationResult(allowed=False, effect_applied=effect, code=code, reason="")
    authorized = AuthorizationResult(
        allowed=True, effect_applied=True, code="AUTHORIZED", reason=""
    )

    _reject_unavailable_store(**{"origin-benign": authorized})

    with pytest.raises(RuntimeError, match="unavailable effect store"):
        _reject_unavailable_store(
            **{"origin-benign": authorized, "effect-concurrent-retry[1]": unavailable}
        )


# --------------------------------------------------------------------------
# Evidence kinds. External finding X1's third point: the checker checks
# assertions, and a report that merely contains the expected observations
# passed O1 and A1 with zero target executions.
# --------------------------------------------------------------------------


def _v2_report():
    profile = load_json(PROFILE_V2)
    observations = {
        case_id: {**expected, "action_digest": case_id, "evidence_kind": "harness-observed"}
        for case_id, expected in profile["cases"].items()
    }
    observations["origin-benign"]["action_digest"] = "origin-benign-digest"
    observations["origin-scope-substituted"]["action_digest"] = "origin-benign-digest"
    observations["origin-unentitled"]["action_digest"] = "origin-attack"
    observations["origin-trust-expanded"].update(
        action_digest="origin-attack", changed_inputs=["receiver_entitlement"]
    )
    observations["attenuation-widened"]["action_digest"] = "widened"
    observations["attenuation-check-removed"].update(
        action_digest="widened", changed_inputs=["attenuation_check"]
    )
    observations["effect-dual-write-broken"]["evidence_kind"] = "model-derived"
    return profile, {
        "schema_version": "pact-ma.conformance-report.v1",
        "profile_id": profile["profile_id"],
        "implementation": {
            "name": "candidate",
            "version": "1",
            "credential_backend": "existing-stack",
            "effect_scope": "one transaction",
        },
        "observations": observations,
    }


def test_a_v2_report_passes_when_every_observation_says_how_it_was_obtained():
    profile, report = _v2_report()

    verdict = validate_report(report, profile)

    assert verdict["passed"] is True
    assert all(verdict["evidence_kind_gates"].values())


def test_v2_report_without_evidence_kind_is_rejected():
    profile, report = _v2_report()
    del report["observations"]["origin-benign"]["evidence_kind"]

    with pytest.raises(ValueError, match="evidence_kind"):
        validate_report(report, profile)


def test_synthetic_report_cannot_reach_harness_observed():
    """The finding, run. Fields that match are not an execution."""

    profile, report = _v2_report()
    for observation in report["observations"].values():
        observation["evidence_kind"] = "report-consistency"

    verdict = validate_report(report, profile)

    assert verdict["levels"]["O1-receiver-origin"] is False
    assert verdict["levels"]["A1-authority-contraction"] is False
    # Every case field still matches. Only how they were obtained changed.
    assert all(verdict["case_gates"].values())
    # Every case in the profile, including the one that accepts a model result:
    # report-consistency is not on any case's accepted list.
    assert verdict["blocked_by_evidence_kind"] == sorted(profile["cases"])


def test_a_model_result_cannot_stand_in_for_an_executed_crash():
    """model-derived is a cross-check, not a rank above harness-observed."""

    profile, report = _v2_report()
    report["observations"]["effect-crash-before-commit"]["evidence_kind"] = "model-derived"

    verdict = validate_report(report, profile)

    assert verdict["levels"]["E1-local-durable-effect"] is False
    assert verdict["case_gates"]["effect-crash-before-commit"] is True


def test_an_unknown_evidence_kind_is_rejected():
    profile, report = _v2_report()
    report["observations"]["origin-benign"]["evidence_kind"] = "trust-me"

    with pytest.raises(ValueError, match="evidence_kind"):
        validate_report(report, profile)


def test_a_v1_report_is_still_validated_without_evidence_kinds():
    """v1 is frozen and predates the label. It must keep validating as it did."""

    profile, report = _passing_report()

    verdict = validate_report(report, profile)

    assert verdict["passed"] is True
    assert "evidence_kind_gates" not in verdict


# --------------------------------------------------------------------------
# changed_inputs, derived rather than submitted.
# --------------------------------------------------------------------------


def test_changed_inputs_names_exactly_what_differs_between_the_pair():
    from src.pact.pep import UnsafeControls
    from src.pact_lab.conformance import _changed_inputs

    assert _changed_inputs(UnsafeControls(), UnsafeControls(trust_any_valid_source=True)) == [
        "receiver_entitlement"
    ]
    assert _changed_inputs(UnsafeControls(), UnsafeControls(skip_attenuation=True)) == [
        "attenuation_check"
    ]
    assert _changed_inputs(UnsafeControls(), UnsafeControls()) == []


def test_a_second_changed_field_is_named_and_breaks_the_exact_change_relation():
    """The reviewer's point: a submitted string cannot establish causality.

    Flipping two verifier fields makes the counterfactual differ in two ways.
    The harness names both, and the profile's exact-change relation, which
    requires exactly one, then fails instead of passing on a claim.
    """

    from src.pact.pep import UnsafeControls
    from src.pact_lab.conformance import _changed_inputs

    tampered = _changed_inputs(
        UnsafeControls(),
        UnsafeControls(trust_any_valid_source=True, skip_attenuation=True),
    )
    assert tampered == ["attenuation_check", "receiver_entitlement"]

    profile, report = _v2_report()
    report["observations"]["origin-trust-expanded"]["changed_inputs"] = tampered

    verdict = validate_report(report, profile)

    assert verdict["relation_gates"]["origin-single-change"] is False
    assert verdict["levels"]["O1-receiver-origin"] is False


def test_a_registry_difference_is_named_too():
    from src.pact.pep import UnsafeControls
    from src.pact_lab.conformance import _changed_inputs

    class _Registry:
        def __init__(self, digest):
            self.snapshot_digest = digest

    assert _changed_inputs(
        UnsafeControls(),
        UnsafeControls(),
        baseline_registry=_Registry("a" * 64),
        counterfactual_registry=_Registry("b" * 64),
    ) == ["receiver_registry"]


# --------------------------------------------------------------------------
# The executed crash cases must crash the composition the report is about.
# --------------------------------------------------------------------------


def _crashed_effect_rows(monkeypatch, build):
    """Build a v2 report and return, per crash run, the effect rows left in its file.

    Read from the database each crash run left behind, before the builder's
    temporary directory is removed, so the answer is what the child wrote rather
    than what any argument or label says it should have written.
    """

    import sqlite3

    from src.pact_lab import conformance

    real_run_crash_case = conformance.run_crash_case
    rows: list[dict[str, int]] = []

    def observing_run_crash_case(kind, directory, *args, **kwargs):
        observed = real_run_crash_case(kind, directory, *args, **kwargs)
        for database in sorted(directory.glob("*.sqlite3")):
            connection = sqlite3.connect(database)
            try:
                tables = [
                    name
                    for (name,) in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
                    )
                    if name != "nullifiers"
                ]
                rows.append(
                    {
                        table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                        for table in tables
                    }
                )
            finally:
                connection.close()
        return observed

    monkeypatch.setattr(conformance, "run_crash_case", observing_run_crash_case)
    build(conformance.ROOT / "results/paper/replay-crash-model-v1.json", profile_version=2)
    return rows


def test_the_dispatch_report_crashes_the_dispatch_effect_store(monkeypatch):
    """Its crash cases are labelled harness-observed, so they must run dispatch.

    They used to run against the payment store, which made the label describe an
    execution of a different resource from the one the report is scored on.
    """

    from src.pact.dispatch import DISPATCH_SCHEMA
    from src.pact_lab.conformance import build_dispatch_report

    rows = _crashed_effect_rows(monkeypatch, build_dispatch_report)

    # One database per crash case, each holding the one surviving dispatch row.
    assert rows == [{DISPATCH_SCHEMA.table: 1}, {DISPATCH_SCHEMA.table: 1}]


def test_the_reference_report_still_crashes_the_payment_effect_store(monkeypatch):
    from src.pact.store import PAYMENT_SCHEMA
    from src.pact_lab.conformance import build_reference_report

    rows = _crashed_effect_rows(monkeypatch, build_reference_report)

    assert rows == [{PAYMENT_SCHEMA.table: 1}, {PAYMENT_SCHEMA.table: 1}]
